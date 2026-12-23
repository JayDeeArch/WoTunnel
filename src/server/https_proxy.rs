use bytes::BytesMut;
use dashmap::DashMap;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use crate::common::cidr::source_ip_allowed;
use crate::common::counting_io::CountingIo;
use crate::common::sockets::{close_with_rst, configure_tcp_nodelay};
use crate::common::{canonicalize_addr, unix_timestamp_secs};
use crate::config::normalize_and_validate_hostname;
use crate::proto::codec::{PrefixedStream, data_header_framed, recv_msg_required, send_msg};
use crate::proto::{DATA_OPEN_TIMEOUT_SECS, OpenRequest, OpenResponse, ProxyProtocol};
use crate::server::control::{ServerEvent, SessionRegistry};
use crate::server::forward::ManageError;
use crate::server::stats::ServerStats;
use crate::server::store::{HttpsRouteRow, Store};
use crate::server::sync_all_client_rules;

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_REDIRECT_HEADER_BYTES: usize = 8 * 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const REDIRECT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct HttpsRouteInput {
    pub client_id: String,
    pub name: String,
    pub hostname: String,
    pub target_host: String,
    pub target_port: u16,
    pub allow_cidrs: Vec<IpNet>,
    pub preserve_host: bool,
    pub max_conns: Option<u32>,
    pub enabled: bool,
}

struct ActiveHttpsRoute {
    row: HttpsRouteRow,
    sem: Arc<Semaphore>,
}

pub struct HttpsProxyManager {
    routes_by_id: DashMap<String, Arc<ActiveHttpsRoute>>,
    routes_by_host: DashMap<String, Arc<ActiveHttpsRoute>>,
    registry: Arc<SessionRegistry>,
    stats: Arc<ServerStats>,
    default_max_conns: u32,
    manage_lock: Mutex<()>,
}

impl HttpsProxyManager {
    pub fn new(
        registry: Arc<SessionRegistry>,
        stats: Arc<ServerStats>,
        default_max_conns: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            routes_by_id: DashMap::new(),
            routes_by_host: DashMap::new(),
            registry,
            stats,
            default_max_conns: default_max_conns.max(1),
            manage_lock: Mutex::new(()),
        })
    }

    pub fn load_from_store(&self, rows: &[HttpsRouteRow]) {
        self.routes_by_id.clear();
        self.routes_by_host.clear();
        for row in rows {
            if row.enabled {
                self.insert_active(row.clone());
            }
        }
    }

    pub fn is_route_loaded(&self, id: &str) -> bool {
        self.routes_by_id.contains_key(id)
    }

    fn insert_active(&self, row: HttpsRouteRow) {
        let sem = Arc::new(Semaphore::new(row.max_conns.max(1) as usize));
        let entry = Arc::new(ActiveHttpsRoute {
            row: row.clone(),
            sem,
        });
        self.routes_by_id.insert(row.id.clone(), entry.clone());
        self.routes_by_host.insert(row.hostname.clone(), entry);
    }

    fn remove_active(&self, id: &str) {
        if let Some((_, active)) = self.routes_by_id.remove(id) {
            self.routes_by_host
                .remove_if(&active.row.hostname, |_, cur| cur.row.id == id);
        }
    }

    fn resolve_route(&self, host: &str) -> Option<Arc<ActiveHttpsRoute>> {
        let norm = normalize_lookup_host(host)?;
        if let Some(exact) = self.routes_by_host.get(&norm) {
            return Some(exact.value().clone());
        }
        // Single-level wildcard lookup: `foo.example.com` -> `*.example.com`
        if let Some((_, parent)) = norm.split_once('.') {
            let wildcard = format!("*.{parent}");
            if let Some(wc) = self.routes_by_host.get(&wildcard) {
                return Some(wc.value().clone());
            }
        }
        None
    }

    pub async fn add_route_live(
        &self,
        store: &Store,
        input: HttpsRouteInput,
        actor: &str,
    ) -> Result<HttpsRouteRow, ManageError> {
        let _guard = self.manage_lock.lock().await;
        let hostname = Self::validate_input(&input)?;
        if store.get_client(&input.client_id).await?.is_none() {
            return Err(ManageError::NotFound(format!(
                "client '{}'",
                input.client_id
            )));
        }

        let id = format!("https_{}", ulid::Ulid::new());
        let row = self.build_route_row(id.clone(), &id, hostname, unix_timestamp_secs(), input);
        let inserted = store.insert_https_route(row, actor.to_owned()).await?;

        if inserted.enabled {
            self.insert_active(inserted.clone());
        }

        sync_all_client_rules(&self.registry, store).await;
        if inserted.enabled {
            self.registry
                .push_rule_added(&inserted.client_id, inserted.to_wire_rule())
                .await;
        }
        self.registry.emit(ServerEvent::RuleChanged {
            rule_id: inserted.id.clone(),
        });
        Ok(inserted)
    }

    pub async fn update_route_live(
        &self,
        store: &Store,
        id: &str,
        input: HttpsRouteInput,
        actor: &str,
    ) -> Result<HttpsRouteRow, ManageError> {
        let _guard = self.manage_lock.lock().await;
        let hostname = Self::validate_input(&input)?;
        let old = store
            .get_https_route(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("https route '{id}'")))?;
        if store.get_client(&input.client_id).await?.is_none() {
            return Err(ManageError::NotFound(format!(
                "client '{}'",
                input.client_id
            )));
        }

        let new_row =
            self.build_route_row(old.id.clone(), &old.name, hostname, old.created_at, input);
        let updated = store.update_https_route(new_row, actor.to_owned()).await?;

        self.remove_active(id);
        if updated.enabled {
            self.insert_active(updated.clone());
        }

        sync_all_client_rules(&self.registry, store).await;
        if old.client_id != updated.client_id {
            if old.enabled {
                self.registry
                    .push_rule_removed(&old.client_id, &old.id)
                    .await;
            }
            if updated.enabled {
                self.registry
                    .push_rule_added(&updated.client_id, updated.to_wire_rule())
                    .await;
            }
        } else if updated.enabled && !old.enabled {
            self.registry
                .push_rule_added(&updated.client_id, updated.to_wire_rule())
                .await;
        } else if !updated.enabled && old.enabled {
            self.registry
                .push_rule_removed(&updated.client_id, &updated.id)
                .await;
        } else if updated.enabled {
            self.registry
                .push_rule_updated(&updated.client_id, updated.to_wire_rule())
                .await;
        }

        self.registry.emit(ServerEvent::RuleChanged {
            rule_id: updated.id.clone(),
        });
        Ok(updated)
    }

    pub async fn toggle_route_live(
        &self,
        store: &Store,
        id: &str,
        enabled: bool,
        actor: &str,
    ) -> Result<HttpsRouteRow, ManageError> {
        let row = store
            .get_https_route(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("https route '{id}'")))?;
        let input = HttpsRouteInput {
            client_id: row.client_id,
            name: row.name,
            hostname: row.hostname,
            target_host: row.target_host,
            target_port: row.target_port,
            allow_cidrs: row.allow_cidrs,
            preserve_host: row.preserve_host,
            max_conns: Some(row.max_conns),
            enabled,
        };
        self.update_route_live(store, id, input, actor).await
    }

    pub async fn delete_route_live(
        &self,
        store: &Store,
        id: &str,
        actor: &str,
    ) -> Result<(), ManageError> {
        let _guard = self.manage_lock.lock().await;
        let old = store
            .get_https_route(id)
            .await?
            .ok_or_else(|| ManageError::NotFound(format!("https route '{id}'")))?;

        self.remove_active(id);
        store
            .delete_https_route(id.to_owned(), actor.to_owned())
            .await?;

        sync_all_client_rules(&self.registry, store).await;
        if old.enabled {
            self.registry
                .push_rule_removed(&old.client_id, &old.id)
                .await;
        }
        self.registry
            .emit(ServerEvent::RuleChanged { rule_id: old.id });
        Ok(())
    }

    pub async fn remove_client_routes(&self, client_id: &str) {
        let _guard = self.manage_lock.lock().await;
        let ids: Vec<String> = self
            .routes_by_id
            .iter()
            .filter(|e| e.value().row.client_id == client_id)
            .map(|e| e.key().clone())
            .collect();
        for id in ids {
            self.remove_active(&id);
        }
    }

    fn validate_input(input: &HttpsRouteInput) -> Result<String, ManageError> {
        if input.target_host.trim().is_empty() || input.target_port == 0 {
            return Err(ManageError::Validation(
                "target_host and target_port must be valid".into(),
            ));
        }
        normalize_and_validate_hostname(&input.hostname).map_err(ManageError::Validation)
    }

    fn build_route_row(
        &self,
        id: String,
        fallback_name: &str,
        hostname: String,
        created_at: i64,
        input: HttpsRouteInput,
    ) -> HttpsRouteRow {
        let name = if input.name.trim().is_empty() {
            fallback_name.to_owned()
        } else {
            input.name.trim().to_owned()
        };
        HttpsRouteRow {
            id,
            client_id: input.client_id,
            name,
            hostname,
            target_host: input.target_host.trim().to_owned(),
            target_port: input.target_port,
            allow_cidrs: input.allow_cidrs,
            preserve_host: input.preserve_host,
            max_conns: input.max_conns.unwrap_or(self.default_max_conns).max(1),
            enabled: input.enabled,
            created_at,
        }
    }
}

pub async fn run_https_accept_loop(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    manager: Arc<HttpsProxyManager>,
    shutdown: CancellationToken,
) {
    let acceptor = TlsAcceptor::from(tls_config);
    if let Ok(local) = listener.local_addr() {
        info!(%local, "HTTPS reverse proxy listening");
    }

    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(err) = result {
                    error!(%err, "HTTPS connection task failed");
                }
            }
            _ = shutdown.cancelled() => {
                debug!("HTTPS reverse proxy accept loop cancelled");
                break;
            }
            accepted = listener.accept() => {
                let (tcp, peer_raw) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(error = %e, "HTTPS proxy accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                configure_tcp_nodelay(&tcp);
                let peer = canonicalize_addr(peer_raw);
                let local = tcp.local_addr().map(canonicalize_addr).unwrap_or(peer);
                let acceptor = acceptor.clone();
                let mgr = manager.clone();
                let cancel = shutdown.child_token();
                connections.spawn(async move {
                    handle_https_connection(tcp, peer, local, acceptor, mgr, cancel).await;
                });
            }
        }
    }
    drop(listener);
    while let Some(result) = connections.join_next().await {
        if let Err(err) = result {
            error!(%err, "HTTPS connection task failed during shutdown");
        }
    }
}

async fn handle_https_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    acceptor: TlsAcceptor,
    manager: Arc<HttpsProxyManager>,
    cancel: CancellationToken,
) {
    let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!(%peer, error = %e, "HTTPS proxy TLS handshake failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "HTTPS proxy TLS handshake timed out");
            return;
        }
    };

    let sni = tls_stream.get_ref().1.server_name().map(str::to_owned);
    let mut tls_stream = tls_stream;

    let head = match read_http_head(&mut tls_stream, MAX_HTTP_HEADER_BYTES, HTTP_HEAD_TIMEOUT).await
    {
        Ok(h) => h,
        Err(HttpHeadError::Closed) => return,
        Err(HttpHeadError::TooLarge) => {
            let _ = write_http_error(
                &mut tls_stream,
                "431 Request Header Fields Too Large",
                "request headers exceed limit",
            )
            .await;
            return;
        }
        Err(HttpHeadError::BadRequest | HttpHeadError::Timeout) => {
            let _ = write_http_error(&mut tls_stream, "400 Bad Request", "malformed HTTP request")
                .await;
            return;
        }
    };

    let parsed = match parse_http_head(&head.raw_head) {
        Some(p) => p,
        None => {
            let _ =
                write_http_error(&mut tls_stream, "400 Bad Request", "invalid HTTP headers").await;
            return;
        }
    };

    let effective_host = parsed
        .host_header
        .as_deref()
        .or(sni.as_deref())
        .unwrap_or("");
    let Some(active) = manager.resolve_route(effective_host) else {
        debug!(%peer, host = %effective_host, "HTTPS proxy route not found");
        let _ = write_http_error(
            &mut tls_stream,
            "404 Not Found",
            "no PortLink HTTPS route configured for this host",
        )
        .await;
        return;
    };

    let route = &active.row;
    let stats = manager.stats.rule(&route.id);

    if !source_ip_allowed(&route.allow_cidrs, peer.ip()) {
        stats.total_conns_acl_denied.fetch_add(1, Ordering::Relaxed);
        let _ = write_http_error(
            &mut tls_stream,
            "403 Forbidden",
            "source IP is not permitted for this route",
        )
        .await;
        return;
    }

    let Some(session) = manager.registry.get_session(&route.client_id) else {
        stats.total_conns_offline.fetch_add(1, Ordering::Relaxed);
        let _ = write_http_error(
            &mut tls_stream,
            "502 Bad Gateway",
            "tunnel client is currently offline",
        )
        .await;
        return;
    };

    let Ok(_permit) = active.sem.clone().try_acquire_owned() else {
        stats.total_conns_max_conns.fetch_add(1, Ordering::Relaxed);
        let _ = write_http_error(
            &mut tls_stream,
            "503 Service Unavailable",
            "route connection limit reached",
        )
        .await;
        return;
    };

    let open_res = tokio::time::timeout(Duration::from_secs(DATA_OPEN_TIMEOUT_SECS), async {
        let stream = session.mux.open_stream().await?;
        let mut framed = data_header_framed(stream);
        let req = OpenRequest::Tcp {
            rule_id: route.id.clone(),
            peer,
            local,
            proxy_protocol: ProxyProtocol::Off,
        };
        send_msg(&mut framed, &req).await?;
        let resp: OpenResponse = recv_msg_required(&mut framed).await?;
        Ok::<_, anyhow::Error>((framed, resp))
    })
    .await;

    let (framed, resp) = match open_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            debug!(
                route_id = %route.id,
                %peer,
                error = %e,
                "HTTPS proxy failed opening mux stream"
            );
            stats.total_conns_open_err.fetch_add(1, Ordering::Relaxed);
            let _ = write_http_error(
                &mut tls_stream,
                "502 Bad Gateway",
                "failed to open tunnel stream",
            )
            .await;
            return;
        }
        Err(_) => {
            debug!(route_id = %route.id, %peer, "HTTPS proxy timed out opening mux stream");
            stats.total_conns_open_err.fetch_add(1, Ordering::Relaxed);
            let _ = write_http_error(
                &mut tls_stream,
                "504 Gateway Timeout",
                "timed out waiting for tunnel client",
            )
            .await;
            return;
        }
    };

    if let OpenResponse::Err { code } = resp {
        debug!(route_id = %route.id, %peer, ?code, "client rejected HTTPS route stream");
        stats.total_conns_open_err.fetch_add(1, Ordering::Relaxed);
        let _ = write_http_error(
            &mut tls_stream,
            "502 Bad Gateway",
            "upstream target connection failed",
        )
        .await;
        return;
    }

    stats.total_conns_ok.fetch_add(1, Ordering::Relaxed);
    let _active_guard = ServerStats::active_conn_guard(stats.clone());

    let rewritten = rewrite_request_head(
        &parsed,
        effective_host,
        peer.ip(),
        route.preserve_host,
        &route.target_host,
        route.target_port,
    );

    let mut tunnel = PrefixedStream::from_framed(framed);
    if let Err(e) = tunnel.write_all(&rewritten).await {
        debug!(route_id = %route.id, %peer, error = %e, "failed forwarding HTTP head");
        return;
    }
    stats.bytes.record_rx(rewritten.len());

    if !head.trailing.is_empty() {
        if let Err(e) = tunnel.write_all(&head.trailing).await {
            debug!(route_id = %route.id, %peer, error = %e, "failed forwarding buffered HTTP body");
            return;
        }
        stats.bytes.record_rx(head.trailing.len());
    }

    let mut counted_tls = CountingIo::new(tls_stream, stats.bytes.clone());
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = session.cancel.cancelled() => {}
        res = tokio::io::copy_bidirectional(&mut counted_tls, &mut tunnel) => {
            if let Err(e) = res {
                debug!(route_id = %route.id, %peer, error = %e, "HTTPS proxy relay ended");
            }
        }
    }
}

pub async fn run_http_redirect_loop(
    listener: TcpListener,
    https_port: u16,
    shutdown: CancellationToken,
) {
    if let Ok(local) = listener.local_addr() {
        info!(%local, https_port, "HTTP -> HTTPS redirect listener active");
    }

    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(err) = result {
                    error!(%err, "HTTP redirect connection task failed");
                }
            }
            _ = shutdown.cancelled() => {
                debug!("HTTP redirect listener cancelled");
                break;
            }
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(error = %e, "HTTP redirect accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                configure_tcp_nodelay(&tcp);
                let cancel = shutdown.clone();
                connections.spawn(async move {
                    tokio::select! {
                        _ = cancel.cancelled() => {}
                        _ = handle_http_redirect(tcp, https_port) => {}
                    }
                });
            }
        }
    }
    drop(listener);
    while let Some(result) = connections.join_next().await {
        if let Err(err) = result {
            error!(%err, "HTTP redirect connection task failed during shutdown");
        }
    }
}

async fn handle_http_redirect(mut tcp: TcpStream, https_port: u16) {
    let head =
        match read_http_head(&mut tcp, MAX_REDIRECT_HEADER_BYTES, REDIRECT_HEAD_TIMEOUT).await {
            Ok(h) => h,
            Err(_) => {
                close_with_rst(tcp);
                return;
            }
        };

    let Some(parsed) = parse_http_head(&head.raw_head) else {
        let _ = write_http_error(&mut tcp, "400 Bad Request", "invalid HTTP request").await;
        return;
    };

    let Some(raw_host) = parsed.host_header.as_deref() else {
        let _ = write_http_error(&mut tcp, "400 Bad Request", "missing Host header").await;
        return;
    };

    let Some(host) = normalize_lookup_host(raw_host) else {
        let _ = write_http_error(&mut tcp, "400 Bad Request", "invalid Host header").await;
        return;
    };

    let target_path = sanitize_redirect_path(&parsed.request_target);
    let port_suffix = if https_port == 443 {
        String::new()
    } else {
        format!(":{https_port}")
    };
    let location = format!("https://{host}{port_suffix}{target_path}");
    let resp = format!(
        "HTTP/1.1 308 Permanent Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = tcp.write_all(resp.as_bytes()).await;
    let _ = tcp.shutdown().await;
}

// ============================================================================
// HTTP/1.1 Head Parsing & Rewriting Helpers
// ============================================================================

struct RawHttpHead {
    raw_head: Vec<u8>,
    trailing: Vec<u8>,
}

enum HttpHeadError {
    Closed,
    TooLarge,
    BadRequest,
    Timeout,
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
    timeout: Duration,
) -> Result<RawHttpHead, HttpHeadError> {
    let mut buf = BytesMut::with_capacity(2048);
    let read_fut = async {
        loop {
            if let Some(pos) = find_header_end(&buf) {
                let raw_head = buf[..pos].to_vec();
                let trailing = buf[pos + 4..].to_vec();
                return Ok(RawHttpHead { raw_head, trailing });
            }
            if buf.len() >= max_bytes {
                return Err(HttpHeadError::TooLarge);
            }
            let mut chunk = [0u8; 2048];
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| HttpHeadError::Closed)?;
            if n == 0 {
                return if buf.is_empty() {
                    Err(HttpHeadError::Closed)
                } else {
                    Err(HttpHeadError::BadRequest)
                };
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| HttpHeadError::Timeout)?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct ParsedHttpHead {
    request_line: String,
    request_target: String,
    headers: Vec<(String, String)>,
    host_header: Option<String>,
    has_upgrade: bool,
}

fn parse_http_head(raw: &[u8]) -> Option<ParsedHttpHead> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let mut parts = request_line.split_whitespace();
    let _method = parts.next()?;
    let request_target = parts.next()?.to_owned();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return None;
    }

    let mut headers = Vec::new();
    let mut host_header = None;
    let mut has_upgrade = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = line.split_once(':')?;
        let name_t = name.trim();
        let val_t = val.trim();
        if name_t.is_empty() {
            return None;
        }
        if name_t.eq_ignore_ascii_case("host") && host_header.is_none() {
            host_header = Some(val_t.to_owned());
        }
        if name_t.eq_ignore_ascii_case("upgrade") && !val_t.is_empty() {
            has_upgrade = true;
        }
        headers.push((name_t.to_owned(), val_t.to_owned()));
    }

    Some(ParsedHttpHead {
        request_line,
        request_target,
        headers,
        host_header,
        has_upgrade,
    })
}

fn rewrite_request_head(
    parsed: &ParsedHttpHead,
    original_host: &str,
    peer_ip: IpAddr,
    preserve_host: bool,
    target_host: &str,
    target_port: u16,
) -> Vec<u8> {
    use std::fmt::Write;
    let mut out = String::with_capacity(512);
    let _ = write!(out, "{}\r\n", parsed.request_line);

    let mut existing_xff: Option<String> = None;
    let mut wrote_host = false;

    for (name, val) in &parsed.headers {
        if name.eq_ignore_ascii_case("x-forwarded-for") {
            match &mut existing_xff {
                Some(prev) => {
                    prev.push_str(", ");
                    prev.push_str(val);
                }
                None => existing_xff = Some(val.clone()),
            }
            continue;
        }
        if name.eq_ignore_ascii_case("x-real-ip")
            || name.eq_ignore_ascii_case("x-forwarded-proto")
            || name.eq_ignore_ascii_case("x-forwarded-host")
        {
            continue;
        }
        if !parsed.has_upgrade && name.eq_ignore_ascii_case("connection") {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            wrote_host = true;
            if preserve_host {
                let _ = write!(out, "Host: {val}\r\n");
            } else {
                let _ = write!(out, "Host: {target_host}:{target_port}\r\n");
            }
            continue;
        }
        let _ = write!(out, "{name}: {val}\r\n");
    }

    if !wrote_host {
        if preserve_host && !original_host.is_empty() {
            let _ = write!(out, "Host: {original_host}\r\n");
        } else {
            let _ = write!(out, "Host: {target_host}:{target_port}\r\n");
        }
    }

    let xff = match existing_xff {
        Some(prev) => format!("{prev}, {peer_ip}"),
        None => peer_ip.to_string(),
    };
    let _ = write!(out, "X-Forwarded-For: {xff}\r\n");
    let _ = write!(out, "X-Real-IP: {peer_ip}\r\n");
    let _ = write!(out, "X-Forwarded-Proto: https\r\n");
    if !original_host.is_empty() {
        let _ = write!(out, "X-Forwarded-Host: {original_host}\r\n");
    }
    if !parsed.has_upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Extract normalized hostname from a `Host` header or SNI value, stripping any `:port`.
pub fn normalize_lookup_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '/', '\\', '@', ' ']) {
        return None;
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let cleaned = host_part.trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn sanitize_redirect_path(target: &str) -> String {
    if target.starts_with('/') && !target.starts_with("//") && !target.contains(['\r', '\n']) {
        target.to_owned()
    } else {
        "/".to_owned()
    }
}

async fn write_http_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn normalizes_host_headers_and_strips_ports() {
        assert_eq!(
            normalize_lookup_host("App.Example.COM:443").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            normalize_lookup_host("sub.example.com.").as_deref(),
            Some("sub.example.com")
        );
        assert_eq!(normalize_lookup_host("bad host/path"), None);
    }

    #[test]
    fn rewrites_forwarded_headers_and_respects_websocket_upgrade() {
        let raw = b"GET /ws HTTP/1.1\r\nHost: app.example.com:8443\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Forwarded-For: 198.51.100.5";
        let parsed = parse_http_head(raw).unwrap();
        assert!(parsed.has_upgrade);

        let out = String::from_utf8(rewrite_request_head(
            &parsed,
            "app.example.com:8443",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            true,
            "127.0.0.1",
            3000,
        ))
        .unwrap();
        assert!(out.contains("Host: app.example.com:8443\r\n"));
        assert!(out.contains("Connection: Upgrade\r\n"));
        assert!(out.contains("Upgrade: websocket\r\n"));
        assert!(out.contains("X-Forwarded-For: 198.51.100.5, 203.0.113.9\r\n"));
        assert!(out.contains("X-Real-IP: 203.0.113.9\r\n"));
        assert!(out.contains("X-Forwarded-Proto: https\r\n"));
        assert!(!out.contains("Connection: close\r\n"));
    }

    #[test]
    fn rewrites_non_upgrade_request_with_connection_close_and_optional_host_rewrite() {
        let raw = b"GET /hello HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive";
        let parsed = parse_http_head(raw).unwrap();
        assert!(!parsed.has_upgrade);

        let out = String::from_utf8(rewrite_request_head(
            &parsed,
            "app.example.com",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            false,
            "127.0.0.1",
            8080,
        ))
        .unwrap();
        assert!(out.contains("Host: 127.0.0.1:8080\r\n"));
        assert!(out.contains("X-Forwarded-Host: app.example.com\r\n"));
        assert!(out.contains("Connection: close\r\n"));
        assert!(!out.contains("keep-alive"));
    }

    #[test]
    fn resolves_exact_before_wildcard_routes() {
        let stats = Arc::new(ServerStats::default());
        let reg = SessionRegistry::new(&[], vec![], stats.clone(), 8, 64);
        let mgr = HttpsProxyManager::new(reg, stats, 1024);

        let mk = |id: &str, host: &str| HttpsRouteRow {
            id: id.into(),
            client_id: "c1".into(),
            name: id.into(),
            hostname: host.into(),
            target_host: "127.0.0.1".into(),
            target_port: 8080,
            allow_cidrs: vec![],
            preserve_host: true,
            max_conns: 64,
            enabled: true,
            created_at: 0,
        };

        mgr.load_from_store(&[mk("wc", "*.example.com"), mk("exact", "api.example.com")]);

        assert_eq!(
            mgr.resolve_route("api.example.com").unwrap().row.id,
            "exact"
        );
        assert_eq!(
            mgr.resolve_route("blog.example.com:443").unwrap().row.id,
            "wc"
        );
        assert!(mgr.resolve_route("deep.sub.example.com").is_none());
        assert!(mgr.resolve_route("other.org").is_none());
    }
}
