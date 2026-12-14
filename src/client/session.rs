use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::client::acl::TargetAcl;
use crate::client::discovery::discover_local_services;
use crate::client::tcp::handle_tcp_open;
use crate::client::udp::handle_udp_open;
use crate::common::backoff::Backoff;
use crate::common::sockets::{configure_tcp_keepalive, configure_tcp_nodelay};
use crate::common::unix_timestamp_ms;
use crate::config::ClientConfig;
use crate::proto::codec::{
    control_framed, data_header_framed, recv_msg, recv_msg_required, send_msg, set_control_postauth,
};
use crate::proto::{
    ControlMsg, DiscoveredService, HEARTBEAT_TIMEOUT_SECS, HelloErrCode, KickReason, MIN_PROTO_VER,
    OpenErrCode, OpenRequest, PROTO_VER, Rule, RuleClientState, capabilities,
};
use crate::transport::tls_yamux::{build_client_tls_config, connect_tls_yamux};
use crate::transport::{MuxSession, MuxStream};

#[derive(Debug, thiserror::Error)]
pub enum ClientRunError {
    #[error("client token was revoked or client is disabled by server")]
    RevokedOrDisabled,
    #[error("client fatal configuration/TLS error: {0}")]
    Fatal(String),
}

enum SessionOutcome {
    Reconnect,
    WaitAndReconnect(Duration),
    Stop(ClientRunError),
}

pub async fn run_client(
    cfg: ClientConfig,
    shutdown: CancellationToken,
) -> Result<(), ClientRunError> {
    let tls_config = build_client_tls_config(cfg.client.server_fingerprint.as_deref())
        .map_err(|e| ClientRunError::Fatal(e.to_string()))?;
    let acl = Arc::new(TargetAcl::from_config(&cfg.acl));
    let mut backoff = Backoff::default();

    loop {
        if shutdown.is_cancelled() {
            info!("client shutdown requested");
            return Ok(());
        }

        match run_single_session(
            &cfg,
            tls_config.clone(),
            acl.clone(),
            &mut backoff,
            &shutdown,
        )
        .await
        {
            SessionOutcome::Reconnect => {
                let delay = backoff.next_delay();
                info!(
                    retry_in_ms = delay.as_millis() as u64,
                    "reconnecting to server"
                );
                tokio::select! {
                    _ = shutdown.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            SessionOutcome::WaitAndReconnect(delay) => {
                info!(retry_in_secs = delay.as_secs(), "waiting before reconnect");
                tokio::select! {
                    _ = shutdown.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            SessionOutcome::Stop(err) => return Err(err),
        }
    }
}

async fn run_single_session(
    cfg: &ClientConfig,
    tls_config: Arc<rustls::ClientConfig>,
    acl: Arc<TargetAcl>,
    backoff: &mut Backoff,
    shutdown: &CancellationToken,
) -> SessionOutcome {
    let server_host = extract_host(&cfg.client.server);
    let tcp = match tokio::select! {
        _ = shutdown.cancelled() => return SessionOutcome::Stop(ClientRunError::Fatal("cancelled".into())),
        res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&cfg.client.server)) => res,
    } {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!(server = %cfg.client.server, error = %e, "TCP connect failed");
            return SessionOutcome::Reconnect;
        }
        Err(_) => {
            warn!(server = %cfg.client.server, "TCP connect timed out");
            return SessionOutcome::Reconnect;
        }
    };

    configure_tcp_nodelay(&tcp);
    configure_tcp_keepalive(&tcp);

    let mux: Arc<dyn MuxSession> =
        match connect_tls_yamux(tcp, &server_host, tls_config, 8192).await {
            Ok(s) => s,
            Err(e) => {
                warn!(server = %cfg.client.server, error = %e, "TLS/mux handshake failed");
                return SessionOutcome::Reconnect;
            }
        };

    let control_stream = match mux.open_stream().await {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "failed opening control stream");
            let _ = mux.close().await;
            return SessionOutcome::Reconnect;
        }
    };

    let mut caps = capabilities::PROXY_PROTO;
    if cfg.client.discovery_enabled {
        caps |= capabilities::LOCAL_DISCOVERY;
    }

    let mut framed = control_framed(control_stream);
    let hello = ControlMsg::Hello {
        proto_ver: PROTO_VER,
        min_proto_ver: MIN_PROTO_VER,
        token: cfg.client.token.expose().to_owned(),
        client_version: env!("CARGO_PKG_VERSION").to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        capabilities: caps,
    };

    if let Err(e) = send_msg(&mut framed, &hello).await {
        warn!(error = %e, "failed sending Hello");
        let _ = mux.close().await;
        return SessionOutcome::Reconnect;
    }

    let hello_reply = match tokio::time::timeout(
        Duration::from_secs(10),
        recv_msg_required::<_, ControlMsg>(&mut framed),
    )
    .await
    {
        Ok(Ok(msg)) => msg,
        Ok(Err(e)) => {
            warn!(error = %e, "failed reading Hello response");
            let _ = mux.close().await;
            return SessionOutcome::Reconnect;
        }
        Err(_) => {
            warn!("timed out waiting for HelloOk");
            let _ = mux.close().await;
            return SessionOutcome::Reconnect;
        }
    };

    let (session_id, client_id, heartbeat_secs) = match hello_reply {
        ControlMsg::HelloOk {
            session_id,
            client_id,
            server_proto_ver: _,
            heartbeat_secs,
            server_time_unix: _,
        } => (session_id, client_id, heartbeat_secs.max(5)),
        ControlMsg::HelloErr { code, message } => {
            error!(?code, %message, "server rejected authentication");
            let _ = mux.close().await;
            return match code {
                HelloErrCode::AuthFailed | HelloErrCode::ClientDisabled => {
                    if cfg.client.exit_on_revoke {
                        SessionOutcome::Stop(ClientRunError::RevokedOrDisabled)
                    } else {
                        SessionOutcome::WaitAndReconnect(Duration::from_secs(300))
                    }
                }
                HelloErrCode::UnsupportedProto => {
                    SessionOutcome::Stop(ClientRunError::Fatal(message))
                }
                HelloErrCode::TooManySessions => {
                    SessionOutcome::WaitAndReconnect(Duration::from_secs(30))
                }
            };
        }
        other => {
            warn!(?other, "unexpected message during Hello handshake");
            let _ = mux.close().await;
            return SessionOutcome::Reconnect;
        }
    };

    set_control_postauth(&mut framed);
    backoff.reset();
    info!(%client_id, %session_id, server = %cfg.client.server, "connected to portlink server");

    let rules: Arc<RwLock<HashMap<String, Rule>>> = Arc::new(RwLock::new(HashMap::new()));
    let session_cancel = shutdown.child_token();
    let (status_tx, mut status_rx) = mpsc::channel::<ControlMsg>(64);

    // Spawn inbound data-stream accept loop.
    let accept_mux = mux.clone();
    let accept_rules = rules.clone();
    let accept_acl = acl.clone();
    let accept_cancel = session_cancel.clone();
    let dial_timeout = Duration::from_secs(cfg.client.dial_timeout_secs);
    let accept_task = tokio::spawn(async move {
        run_data_accept_loop(
            accept_mux,
            accept_rules,
            accept_acl,
            dial_timeout,
            accept_cancel,
        )
        .await;
    });

    let discovery_task = if cfg.client.discovery_enabled {
        let disc_acl = acl.clone();
        let disc_tx = status_tx.clone();
        let disc_cancel = session_cancel.clone();
        let disc_interval = Duration::from_secs(cfg.client.discovery_interval_secs.max(1));
        let include_udp = cfg.client.discovery_include_udp;
        Some(tokio::spawn(async move {
            run_discovery_loop(disc_acl, disc_tx, disc_interval, include_udp, disc_cancel).await;
        }))
    } else {
        None
    };

    let mut ping_seq: u64 = 0;
    let mut ping_tick = tokio::time::interval(Duration::from_secs(u64::from(heartbeat_secs)));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_tick.tick().await;

    let mut last_rx = tokio::time::Instant::now();
    let timeout_dur = Duration::from_secs(HEARTBEAT_TIMEOUT_SECS);
    let mut watchdog = tokio::time::interval(Duration::from_secs(5));
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut outcome = SessionOutcome::Reconnect;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                outcome = SessionOutcome::Reconnect;
                break;
            }
            msg_res = recv_msg::<_, ControlMsg>(&mut framed) => {
                match msg_res {
                    Ok(Some(msg)) => {
                        last_rx = tokio::time::Instant::now();
                        match msg {
                            ControlMsg::SyncRules { generation: _, rules: list } => {
                                let count = list.len();
                                {
                                    let mut map = rules.write().await;
                                    map.clear();
                                    for r in &list {
                                        map.insert(r.id.clone(), r.clone());
                                    }
                                }
                                info!(rule_count = count, "synchronized rules from server");
                                for r in list {
                                    spawn_rule_acl_check(r, acl.clone(), status_tx.clone());
                                }
                            }
                            ControlMsg::RuleAdded { generation: _, rule }
                            | ControlMsg::RuleUpdated { generation: _, rule } => {
                                {
                                    let mut map = rules.write().await;
                                    map.insert(rule.id.clone(), rule.clone());
                                }
                                info!(rule_id = %rule.id, target = %format!("{}:{}", rule.target_host, rule.target_port), "rule active");
                                spawn_rule_acl_check(rule, acl.clone(), status_tx.clone());
                            }
                            ControlMsg::RuleRemoved { generation: _, rule_id } => {
                                rules.write().await.remove(&rule_id);
                                info!(%rule_id, "rule removed");
                            }
                            ControlMsg::Ping { seq, sent_at_ms } => {
                                if send_msg(&mut framed, &ControlMsg::Pong { seq, echoed_at_ms: sent_at_ms }).await.is_err() {
                                    break;
                                }
                            }
                            ControlMsg::Pong { .. } => {}
                            ControlMsg::Kick { reason } => {
                                warn!(?reason, "kicked by server");
                                outcome = match reason {
                                    KickReason::ReplacedByNewSession => {
                                        SessionOutcome::WaitAndReconnect(Duration::from_secs(30))
                                    }
                                    KickReason::TokenRevoked | KickReason::ClientDisabled => {
                                        if cfg.client.exit_on_revoke {
                                            SessionOutcome::Stop(ClientRunError::RevokedOrDisabled)
                                        } else {
                                            SessionOutcome::WaitAndReconnect(Duration::from_secs(300))
                                        }
                                    }
                                    KickReason::ServerShutdown => SessionOutcome::Reconnect,
                                };
                                break;
                            }
                            _ => {}
                        }
                    }
                    Ok(None) => {
                        info!("control stream closed by server");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, "control stream error");
                        break;
                    }
                }
            }
            Some(status_msg) = status_rx.recv() => {
                if send_msg(&mut framed, &status_msg).await.is_err() {
                    break;
                }
            }
            _ = ping_tick.tick() => {
                ping_seq = ping_seq.wrapping_add(1);
                if send_msg(&mut framed, &ControlMsg::Ping { seq: ping_seq, sent_at_ms: unix_timestamp_ms() }).await.is_err() {
                    break;
                }
            }
            _ = watchdog.tick() => {
                if last_rx.elapsed() >= timeout_dur {
                    warn!("server heartbeat timed out");
                    break;
                }
            }
        }
    }

    session_cancel.cancel();
    let _ = mux.close().await;
    let _ = accept_task.await;
    if let Some(task) = discovery_task {
        let _ = task.await;
    }
    outcome
}

async fn run_discovery_loop(
    acl: Arc<TargetAcl>,
    tx: mpsc::Sender<ControlMsg>,
    interval: Duration,
    include_udp: bool,
    cancel: CancellationToken,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_sent: Option<Vec<DiscoveredService>> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tick.tick() => {
                let scan_acl = acl.clone();
                let services = match tokio::task::spawn_blocking(move || {
                    discover_local_services(&scan_acl, include_udp)
                })
                .await
                {
                    Ok(list) => list,
                    Err(e) => {
                        debug!(error = %e, "local service discovery task failed");
                        continue;
                    }
                };

                let changed = last_sent.as_ref().is_none_or(|prev| prev != &services);
                if changed {
                    debug!(
                        count = services.len(),
                        "sending local service discovery propositions"
                    );
                    if tx
                        .send(ControlMsg::DiscoveredServices {
                            services: services.clone(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    last_sent = Some(services);
                }
            }
        }
    }
}

fn spawn_rule_acl_check(rule: Rule, acl: Arc<TargetAcl>, tx: mpsc::Sender<ControlMsg>) {
    tokio::spawn(async move {
        let state = match acl
            .resolve_and_filter(&rule.target_host, rule.target_port)
            .await
        {
            Ok(_) => RuleClientState::Active,
            Err(e) => RuleClientState::Rejected {
                reason: e.to_string(),
            },
        };
        let _ = tx
            .send(ControlMsg::RuleStatus {
                rule_id: rule.id,
                state,
            })
            .await;
    });
}

async fn run_data_accept_loop(
    mux: Arc<dyn MuxSession>,
    rules: Arc<RwLock<HashMap<String, Rule>>>,
    acl: Arc<TargetAcl>,
    dial_timeout: Duration,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = mux.accept_stream() => {
                match res {
                    Ok(Some(stream)) => {
                        let rules = rules.clone();
                        let acl = acl.clone();
                        tokio::spawn(async move {
                            dispatch_data_stream(stream, rules, acl, dial_timeout).await;
                        });
                    }
                    Ok(None) => break,
                    Err(e) => {
                        debug!(error = %e, "data accept stream ended");
                        break;
                    }
                }
            }
        }
    }
}

async fn dispatch_data_stream(
    stream: MuxStream,
    rules: Arc<RwLock<HashMap<String, Rule>>>,
    acl: Arc<TargetAcl>,
    dial_timeout: Duration,
) {
    let mut framed = data_header_framed(stream);
    let req = match tokio::time::timeout(
        Duration::from_secs(5),
        recv_msg_required::<_, OpenRequest>(&mut framed),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            debug!(error = %e, "failed reading OpenRequest");
            return;
        }
        Err(_) => {
            debug!("timed out waiting for OpenRequest");
            return;
        }
    };

    let rule_id = match &req {
        OpenRequest::Tcp { rule_id, .. } | OpenRequest::Udp { rule_id, .. } => rule_id,
    };
    let Some(rule) = rules.read().await.get(rule_id).cloned() else {
        crate::client::send_open_err(&mut framed, OpenErrCode::RuleNotFound).await;
        return;
    };

    match req {
        OpenRequest::Tcp {
            peer,
            local,
            proxy_protocol,
            ..
        } => {
            handle_tcp_open(framed, rule, peer, local, proxy_protocol, acl, dial_timeout).await;
        }
        OpenRequest::Udp { .. } => {
            handle_udp_open(framed, rule, acl).await;
        }
    }
}

pub fn extract_host(server: &str) -> String {
    if let Some(stripped) = server.strip_prefix('[')
        && let Some((host, _)) = stripped.split_once(']')
    {
        return host.to_owned();
    }
    if let Some((host, _)) = server.rsplit_once(':') {
        return host.to_owned();
    }
    server.to_owned()
}
