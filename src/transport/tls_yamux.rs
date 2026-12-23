use futures_util::future::poll_fn;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[cfg(feature = "server")]
use rustls::pki_types::PrivateKeyDer;
#[cfg(feature = "server")]
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::SocketAddr;
#[cfg(feature = "server")]
use std::path::Path;
use std::sync::Arc;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::config::parse_spki_fingerprint;
#[cfg(feature = "server")]
use crate::config::{TlsConfig, TlsMode};
use crate::transport::{BoxFuture, MuxSession, MuxStream, TransportError};

// ============================================================================
// Minimal DER parser for RFC 7469 SPKI SHA-256 fingerprint
// ============================================================================

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let (len, hdr_len) = read_der_len(input.get(1..)?)?;
    let total_hdr = 1 + hdr_len;
    let end = total_hdr.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some(DerTlv {
        tag,
        full: &input[..end],
        value: &input[total_hdr..end],
        rest: &input[end..],
    })
}

fn read_der_len(input: &[u8]) -> Option<(usize, usize)> {
    let &first = input.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7F) as usize;
    if count == 0 || count > std::mem::size_of::<usize>() || input.len() < 1 + count {
        return None;
    }
    let mut len: usize = 0;
    for &b in &input[1..1 + count] {
        len = (len << 8) | (b as usize);
    }
    Some((len, 1 + count))
}

/// Extract the full DER-encoded `SubjectPublicKeyInfo` TLV from an X.509 certificate.
pub fn extract_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.value;

    // Optional explicit [0] version tag (0xA0)
    if cursor.first() == Some(&0xA0) {
        cursor = read_der_tlv(cursor)?.rest;
    }

    // Skip: serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        cursor = read_der_tlv(cursor)?.rest;
    }

    // Next element is SubjectPublicKeyInfo SEQUENCE
    let spki = read_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return None;
    }
    Some(spki.full)
}

pub fn spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_spki_der(cert_der)?;
    let mut hasher = Sha256::new();
    hasher.update(spki);
    Some(hasher.finalize().into())
}

pub fn format_spki_fingerprint(hash: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(hash))
}

// ============================================================================
// TLS Config Builders (TLS 1.3 only, ring provider)
// ============================================================================

#[derive(Debug)]
struct PinnedSpkiVerifier {
    expected_sha256: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = spki_sha256(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if actual == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn build_client_tls_config(
    pinned_fingerprint: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let provider = crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    let cfg = if let Some(fp) = pinned_fingerprint {
        let expected_sha256 = parse_spki_fingerprint(fp).map_err(TransportError::Tls)?;
        let verifier = Arc::new(PinnedSpkiVerifier {
            expected_sha256,
            algs: provider.signature_verification_algorithms,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    Ok(Arc::new(cfg))
}

#[cfg(feature = "server")]
pub struct ServerTlsMaterial {
    pub tls_config: Arc<rustls::ServerConfig>,
    pub spki_fingerprint: String,
}

#[cfg(feature = "server")]
pub fn load_or_generate_server_tls(
    tls: &TlsConfig,
    data_dir: &Path,
) -> Result<ServerTlsMaterial, TransportError> {
    let (certs, key) = match tls.mode {
        TlsMode::Files => {
            let cert_path = tls
                .cert_path
                .as_ref()
                .ok_or_else(|| TransportError::Tls("missing tls.cert_path".into()))?;
            let key_path = tls
                .key_path
                .as_ref()
                .ok_or_else(|| TransportError::Tls("missing tls.key_path".into()))?;
            load_pem_pair(cert_path, key_path)?
        }
        TlsMode::SelfSigned => {
            std::fs::create_dir_all(data_dir)?;
            let cert_path = data_dir.join("cert.pem");
            let key_path = data_dir.join("key.pem");
            if generated_pair_exists(&cert_path, &key_path)? {
                load_pem_pair(&cert_path, &key_path)?
            } else {
                generate_and_save_self_signed(&cert_path, &key_path)?
            }
        }
    };

    let leaf = certs
        .first()
        .ok_or_else(|| TransportError::Tls("empty certificate chain".into()))?;
    report_certificate_validity(leaf.as_ref(), "control");
    let hash = spki_sha256(leaf.as_ref())
        .ok_or_else(|| TransportError::Tls("failed to extract SPKI from certificate".into()))?;
    let spki_fingerprint = format_spki_fingerprint(&hash);

    let provider = crypto_provider();
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    Ok(ServerTlsMaterial {
        tls_config: Arc::new(server_cfg),
        spki_fingerprint,
    })
}

#[cfg(feature = "server")]
pub fn load_or_generate_https_proxy_tls(
    https_cfg: &crate::config::HttpsProxyConfig,
    data_dir: &Path,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let (certs, key) =
        match https_cfg.tls.mode {
            TlsMode::Files => {
                let cert_path = https_cfg.tls.cert_path.as_ref().ok_or_else(|| {
                    TransportError::Tls("missing https_proxy.tls.cert_path".into())
                })?;
                let key_path = https_cfg.tls.key_path.as_ref().ok_or_else(|| {
                    TransportError::Tls("missing https_proxy.tls.key_path".into())
                })?;
                load_pem_pair(cert_path, key_path)?
            }
            TlsMode::SelfSigned => {
                std::fs::create_dir_all(data_dir)?;
                let cert_path = data_dir.join("https_cert.pem");
                let key_path = data_dir.join("https_key.pem");
                if generated_pair_exists(&cert_path, &key_path)? {
                    load_pem_pair(&cert_path, &key_path)?
                } else {
                    let mut sans: Vec<String> = https_cfg
                        .self_signed_hosts
                        .iter()
                        .map(|h| h.trim().to_owned())
                        .filter(|h| !h.is_empty())
                        .collect();
                    if !sans.iter().any(|h| h == "localhost") {
                        sans.push("localhost".to_owned());
                    }
                    if !sans.iter().any(|h| h == "127.0.0.1") {
                        sans.push("127.0.0.1".to_owned());
                    }
                    generate_and_save_self_signed_with_sans(&cert_path, &key_path, sans)?
                }
            }
        };

    if let Some(leaf) = certs.first() {
        report_certificate_validity(leaf.as_ref(), "https_proxy");
    }
    let provider = crypto_provider();
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

#[cfg(feature = "server")]
fn load_pem_pair(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| TransportError::Tls(format!("invalid cert PEM: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(format!("invalid cert PEM: {e}")))?;

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| TransportError::Tls(format!("invalid key PEM: {e}")))?;

    Ok((certs, key))
}

#[cfg(feature = "server")]
fn generate_and_save_self_signed(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    generate_and_save_self_signed_with_sans(
        cert_path,
        key_path,
        vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
    )
}

#[cfg(feature = "server")]
fn generate_and_save_self_signed_with_sans(
    cert_path: &Path,
    key_path: &Path,
    sans: Vec<String>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|e| TransportError::Tls(format!("rcgen error: {e}")))?;

    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    // The key must become durable first. If publishing the certificate fails,
    // a restart detects the incomplete pair rather than generating a new key.
    publish_new_tls_file(key_path, key_pem.as_bytes())?;
    publish_new_tls_file(cert_path, cert_pem.as_bytes())?;

    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    Ok((vec![cert_der], key_der))
}

#[cfg(feature = "server")]
fn generated_pair_exists(cert_path: &Path, key_path: &Path) -> Result<bool, TransportError> {
    fn present(path: &Path) -> Result<bool, TransportError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => Ok(true),
            Ok(_) => Err(TransportError::Tls(format!(
                "generated TLS path is not a regular file: {}",
                path.display()
            ))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    match (present(cert_path)?, present(key_path)?) {
        (true, true) => Ok(true),
        (false, false) => Ok(false),
        _ => Err(TransportError::Tls(format!(
            "incomplete TLS pair: {} and {}; restore the original pair before restarting",
            cert_path.display(),
            key_path.display()
        ))),
    }
}

/// Publish a fully written file without replacing an existing identity file.
/// Each individual file is atomic; interruption between the two files leaves
/// an incomplete pair that startup rejects, never an identity that it rotates.
#[cfg(feature = "server")]
fn publish_new_tls_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let temp = path.with_file_name(format!(".portlink-tls-{:016x}.tmp", rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        // Closing the handle before linking also works on Windows.
        drop(file);
        std::fs::hard_link(&temp, path)?;
        std::fs::remove_file(&temp)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(feature = "server")]
fn certificate_time(tlv: DerTlv<'_>) -> Option<time::OffsetDateTime> {
    let (year, rest) = match tlv.tag {
        0x17 if tlv.value.len() == 13 => {
            let year = std::str::from_utf8(&tlv.value[..2])
                .ok()?
                .parse::<i32>()
                .ok()?;
            (
                if year >= 50 { 1900 + year } else { 2000 + year },
                &tlv.value[2..],
            )
        }
        0x18 if tlv.value.len() == 15 => {
            let year = std::str::from_utf8(&tlv.value[..4])
                .ok()?
                .parse::<i32>()
                .ok()?;
            (year, &tlv.value[4..])
        }
        _ => return None,
    };
    if rest.last() != Some(&b'Z')
        || !tlv.value[..tlv.value.len() - 1]
            .iter()
            .all(u8::is_ascii_digit)
    {
        return None;
    }
    let number = |start: usize| {
        std::str::from_utf8(&rest[start..start + 2])
            .ok()?
            .parse::<u8>()
            .ok()
    };
    let date = time::Date::from_calendar_date(
        year,
        time::Month::try_from(number(0)?).ok()?,
        number(2)?,
    )
    .ok()?;
    let clock = time::Time::from_hms(number(4)?, number(6)?, number(8)?).ok()?;
    Some(time::PrimitiveDateTime::new(date, clock).assume_utc())
}

#[cfg(feature = "server")]
fn certificate_validity(der: &[u8]) -> Option<(time::OffsetDateTime, time::OffsetDateTime)> {
    let cert = read_der_tlv(der)?;
    let tbs = read_der_tlv(cert.value)?;
    if cert.tag != 0x30 || tbs.tag != 0x30 {
        return None;
    }
    let mut fields = tbs.value;
    if fields.first() == Some(&0xA0) {
        fields = read_der_tlv(fields)?.rest;
    }
    // serialNumber, signature, issuer, then Validity.
    for _ in 0..3 {
        fields = read_der_tlv(fields)?.rest;
    }
    let validity = read_der_tlv(fields)?;
    if validity.tag != 0x30 {
        return None;
    }
    let start = read_der_tlv(validity.value)?;
    let end = read_der_tlv(start.rest)?;
    Some((certificate_time(start)?, certificate_time(end)?))
}

#[cfg(feature = "server")]
fn report_certificate_validity(der: &[u8], component: &str) {
    let Some((not_before, not_after)) = certificate_validity(der) else {
        tracing::warn!(component, "could not read TLS certificate validity dates");
        return;
    };
    let now = time::OffsetDateTime::now_utc();
    let days_remaining = (not_after - now).whole_days();
    if now < not_before || now > not_after || days_remaining <= 30 {
        tracing::warn!(
            component,
            %not_before,
            %not_after,
            days_remaining,
            "TLS certificate is not currently valid or expires within 30 days"
        );
    } else {
        tracing::info!(component, %not_after, days_remaining, "TLS certificate validity");
    }
}

// ============================================================================
// Yamux MuxSession driver
// ============================================================================

enum DriverCmd {
    OpenStream(oneshot::Sender<Result<MuxStream, TransportError>>),
    Close(oneshot::Sender<Result<(), TransportError>>),
}

pub struct YamuxSession {
    peer_addr: SocketAddr,
    cmd_tx: mpsc::Sender<DriverCmd>,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<Result<MuxStream, TransportError>>>,
}

impl YamuxSession {
    pub fn spawn<S>(
        io: S,
        mode: yamux::Mode,
        peer_addr: SocketAddr,
        max_streams: usize,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut cfg = yamux::Config::default();
        // Clear default window cap before raising max_num_streams so yamux's internal assert holds.
        cfg.set_max_connection_receive_window(None);
        cfg.set_max_num_streams(max_streams.max(16));
        if let Some(win) = max_streams
            .max(16)
            .checked_mul(yamux::DEFAULT_CREDIT as usize)
            .filter(|&w| w <= 2 * 1024 * 1024 * 1024)
        {
            cfg.set_max_connection_receive_window(Some(win));
        }

        let conn = yamux::Connection::new(io.compat(), cfg, mode);
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(256);

        tokio::spawn(run_yamux_driver(conn, cmd_rx, inbound_tx));

        Arc::new(Self {
            peer_addr,
            cmd_tx,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
        })
    }
}

async fn run_yamux_driver<S>(
    mut conn: yamux::Connection<tokio_util::compat::Compat<S>>,
    mut cmd_rx: mpsc::Receiver<DriverCmd>,
    inbound_tx: mpsc::Sender<Result<MuxStream, TransportError>>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut pending_opens: VecDeque<oneshot::Sender<Result<MuxStream, TransportError>>> =
        VecDeque::new();
    let mut closing = false;
    let mut closing_reply: Option<oneshot::Sender<Result<(), TransportError>>> = None;

    let _ = poll_fn(|cx| {
        // 1. Drain any pending control commands without blocking inbound frame processing.
        while !closing {
            match cmd_rx.poll_recv(cx) {
                Poll::Ready(Some(DriverCmd::OpenStream(tx))) => pending_opens.push_back(tx),
                Poll::Ready(Some(DriverCmd::Close(tx))) => {
                    closing = true;
                    closing_reply = Some(tx);
                    break;
                }
                Poll::Ready(None) => {
                    closing = true;
                    break;
                }
                Poll::Pending => break,
            }
        }

        // 2. If closing, finish poll_close so buffered frames flush cleanly.
        if closing {
            while let Some(tx) = pending_opens.pop_front() {
                let _ = tx.send(Err(TransportError::Closed));
            }
            match conn.poll_close(cx) {
                Poll::Ready(res) => {
                    if let Some(tx) = closing_reply.take() {
                        let _ = tx.send(res.map_err(|e| TransportError::Mux(e.to_string())));
                    }
                    return Poll::Ready(());
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        // 3. Process outbound stream opens (if any).
        while !pending_opens.is_empty() {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    if let Some(tx) = pending_opens.pop_front() {
                        let wrapped: MuxStream = Box::new(stream.compat());
                        let _ = tx.send(Ok(wrapped));
                    }
                }
                Poll::Ready(Err(e)) => {
                    let msg = e.to_string();
                    while let Some(tx) = pending_opens.pop_front() {
                        let _ = tx.send(Err(TransportError::Mux(msg.clone())));
                    }
                    let _ = inbound_tx.try_send(Err(TransportError::Mux(msg)));
                    return Poll::Ready(());
                }
                Poll::Pending => break,
            }
        }

        // 4. Always poll inbound frames so yamux advances ACKs, window updates, and inbound streams.
        loop {
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    let wrapped: MuxStream = Box::new(stream.compat());
                    if inbound_tx.try_send(Ok(wrapped)).is_err() {
                        // Either receiver dropped or backpressure full; drop stream or stop.
                        if inbound_tx.is_closed() {
                            return Poll::Ready(());
                        }
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    let msg = e.to_string();
                    while let Some(tx) = pending_opens.pop_front() {
                        let _ = tx.send(Err(TransportError::Mux(msg.clone())));
                    }
                    let _ = inbound_tx.try_send(Err(TransportError::Mux(msg)));
                    return Poll::Ready(());
                }
                Poll::Ready(None) => {
                    while let Some(tx) = pending_opens.pop_front() {
                        let _ = tx.send(Err(TransportError::Closed));
                    }
                    return Poll::Ready(());
                }
                Poll::Pending => break,
            }
        }

        Poll::Pending
    })
    .await;
}

impl MuxSession for YamuxSession {
    fn open_stream(&self) -> BoxFuture<'_, Result<MuxStream, TransportError>> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(DriverCmd::OpenStream(tx))
                .await
                .map_err(|_| TransportError::Closed)?;
            rx.await.map_err(|_| TransportError::Closed)?
        })
    }

    fn accept_stream(&self) -> BoxFuture<'_, Result<Option<MuxStream>, TransportError>> {
        Box::pin(async move {
            let mut rx = self.inbound_rx.lock().await;
            match rx.recv().await {
                Some(Ok(stream)) => Ok(Some(stream)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            }
        })
    }

    fn close(&self) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.cmd_tx.send(DriverCmd::Close(tx)).await.is_err() {
                return Ok(());
            }
            rx.await.unwrap_or(Ok(()))
        })
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

pub async fn connect_tls_yamux(
    tcp: TcpStream,
    server_host: &str,
    tls_config: Arc<rustls::ClientConfig>,
    max_streams: usize,
) -> Result<Arc<YamuxSession>, TransportError> {
    let peer_addr = tcp.peer_addr()?;
    let connector = TlsConnector::from(tls_config);
    let sni = ServerName::try_from(server_host.to_owned())
        .or_else(|_| ServerName::try_from("localhost".to_owned()))
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    Ok(YamuxSession::spawn(
        tls_stream,
        yamux::Mode::Client,
        peer_addr,
        max_streams,
    ))
}

pub async fn accept_tls_yamux(
    tcp: TcpStream,
    tls_config: Arc<rustls::ServerConfig>,
    max_streams: usize,
) -> Result<Arc<YamuxSession>, TransportError> {
    let peer_addr = tcp.peer_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);
    let tls_stream = acceptor
        .accept(tcp)
        .await
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    Ok(YamuxSession::spawn(
        tls_stream,
        yamux::Mode::Server,
        peer_addr,
        max_streams,
    ))
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn spki_fingerprint_extracts_from_rcgen_cert() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let fp = spki_sha256(cert.cert.der()).unwrap();
        let formatted = format_spki_fingerprint(&fp);
        assert!(formatted.starts_with("sha256:"));
        assert_eq!(formatted.len(), "sha256:".len() + 64);
    }

    #[test]
    fn pem_pair_loads_generated_certificate_and_key() {
        let tmp = tempfile::tempdir().unwrap();
        let cert_path = tmp.path().join("server.crt");
        let key_path = tmp.path().join("server.key");
        generate_and_save_self_signed(&cert_path, &key_path).unwrap();

        let (certs, key) = load_pem_pair(&cert_path, &key_path).unwrap();
        assert_eq!(certs.len(), 1);
        assert!(!key.secret_der().is_empty());
    }

    #[test]
    fn incomplete_tls_pair_is_not_replaced() {
        for name in ["cert.pem", "key.pem"] {
            let tmp = tempfile::tempdir().unwrap();
            let existing = tmp.path().join(name);
            std::fs::write(&existing, b"preserve me").unwrap();
            let result = load_or_generate_server_tls(&TlsConfig::default(), tmp.path());
            assert!(
                matches!(result, Err(TransportError::Tls(message)) if message.contains("incomplete TLS pair"))
            );
            assert_eq!(std::fs::read(&existing).unwrap(), b"preserve me");
            assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn generated_tls_identity_is_preserved_and_private() {
        let tmp = tempfile::tempdir().unwrap();
        let first = load_or_generate_server_tls(&TlsConfig::default(), tmp.path()).unwrap();
        let key = tmp.path().join("key.pem");
        let original = std::fs::read(&key).unwrap();
        let second = load_or_generate_server_tls(&TlsConfig::default(), tmp.path()).unwrap();
        assert_eq!(first.spki_fingerprint, second.spki_fingerprint);
        assert!(publish_new_tls_file(&key, b"do not replace").is_err());
        assert_eq!(std::fs::read(&key).unwrap(), original);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn certificate_validity_dates_are_parsed() {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (start, end) = certificate_validity(generated.cert.der()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        assert!(start < now && end > now);
        assert!(certificate_validity(b"invalid DER").is_none());
        let utc = read_der_tlv(b"\x17\x0d491231235959Z").unwrap();
        assert_eq!(certificate_time(utc).unwrap().year(), 2049);
        let generalized = read_der_tlv(b"\x18\x0f20500101000000Z").unwrap();
        assert_eq!(certificate_time(generalized).unwrap().year(), 2050);
    }

    #[tokio::test]
    async fn tls_yamux_roundtrip_with_spki_pinning() {
        let tmp = tempfile::tempdir().unwrap();
        let mat = load_or_generate_server_tls(&TlsConfig::default(), tmp.path()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_tls = mat.tls_config.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let session = accept_tls_yamux(tcp, server_tls, 256).await.unwrap();
            let mut stream = session.accept_stream().await.unwrap().unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.shutdown().await.unwrap();
            let _ = session.accept_stream().await;
        });

        let client_tls = build_client_tls_config(Some(&mat.spki_fingerprint)).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let session = connect_tls_yamux(tcp, "localhost", client_tls, 256)
            .await
            .unwrap();
        let mut stream = session.open_stream().await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world");

        session.close().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_rejects_wrong_spki_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let mat = load_or_generate_server_tls(&TlsConfig::default(), tmp.path()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_tls = mat.tls_config.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = accept_tls_yamux(tcp, server_tls, 256).await;
        });

        let wrong_pin = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let client_tls = build_client_tls_config(Some(wrong_pin)).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let res = connect_tls_yamux(tcp, "localhost", client_tls, 256).await;
        assert!(res.is_err());
        server_task.await.unwrap();
    }
}
