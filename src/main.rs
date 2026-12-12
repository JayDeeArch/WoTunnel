#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;
#[cfg(feature = "server")]
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use portlink::config::LogFormat;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "portlink",
    version,
    about = "Lightweight reverse TCP/UDP port forwarder"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run or manage the public server node
    #[cfg(feature = "server")]
    Server {
        #[command(subcommand)]
        sub: Option<ServerSubcommand>,
        /// Path to server.toml
        #[arg(short, long, env = "PORTLINK_SERVER_CONFIG")]
        config: Option<PathBuf>,
        /// Print the server TLS SPKI fingerprint and exit
        #[arg(long)]
        print_fingerprint: bool,
    },
    /// Run the client connector behind NAT/firewall
    #[cfg(feature = "client")]
    Client {
        #[command(subcommand)]
        sub: Option<ClientSubcommand>,
        /// Path to client.toml
        #[arg(short, long, env = "PORTLINK_CLIENT_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Print build version, protocol version, and enabled features
    Version,
}

#[cfg(feature = "server")]
#[derive(Debug, Subcommand)]
enum ServerSubcommand {
    /// Reset an admin user's password in SQLite
    ResetPassword {
        /// Path to server.toml
        #[arg(short, long, env = "PORTLINK_SERVER_CONFIG")]
        config: Option<PathBuf>,
        /// Admin username to reset
        #[arg(long, default_value = "admin")]
        username: String,
        /// New password (if omitted, generates a random password)
        #[arg(long, env = "PORTLINK_NEW_PASSWORD")]
        password: Option<String>,
    },
}

#[cfg(feature = "client")]
#[derive(Debug, Subcommand)]
enum ClientSubcommand {
    /// Verify connectivity, TLS fingerprint, authentication, and optional target ACL
    Check {
        /// Path to client.toml
        #[arg(short, long, env = "PORTLINK_CLIENT_CONFIG")]
        config: Option<PathBuf>,
        /// Optional target HOST:PORT to test ACL + TCP dial
        #[arg(long)]
        target: Option<String>,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Version => {
            println!(
                "portlink {} (proto v{}, features: server={}, client={}, quic={})",
                env!("CARGO_PKG_VERSION"),
                portlink::proto::PROTO_VER,
                cfg!(feature = "server"),
                cfg!(feature = "client"),
                cfg!(feature = "quic"),
            );
            Ok(())
        }
        #[cfg(feature = "server")]
        Command::Server {
            sub,
            config,
            print_fingerprint,
        } => match sub {
            Some(ServerSubcommand::ResetPassword {
                config: sub_cfg,
                username,
                password,
            }) => {
                let path = sub_cfg.or(config);
                let cfg = portlink::config::ServerConfig::load(path.as_deref())?;
                let rt = build_runtime(1)?;
                rt.block_on(async move {
                    let db_path = cfg.server.data_dir.join("portlink.db");
                    let store = portlink::server::store::Store::open(&db_path)?;
                    let pw = password
                        .unwrap_or_else(portlink::server::web::auth::generate_random_password);
                    let hash = portlink::server::web::auth::hash_password(pw.clone()).await?;
                    store.create_admin_user(username.clone(), hash).await?;
                    println!("Admin user '{username}' password reset to: {pw}");
                    Ok(())
                })
            }
            None => {
                let cfg = portlink::config::ServerConfig::load(config.as_deref())?;
                if print_fingerprint {
                    let mat = portlink::transport::tls_yamux::load_or_generate_server_tls(
                        &cfg.tls,
                        &cfg.server.data_dir,
                    )?;
                    println!("{}", mat.spki_fingerprint);
                    return Ok(());
                }
                init_tracing(cfg.server.log_format);
                let rt = build_runtime(cfg.server.worker_threads)?;
                rt.block_on(async move {
                    let shutdown = CancellationToken::new();
                    spawn_signal_handler(shutdown.clone());
                    let server =
                        portlink::server::RunningServer::start(cfg.clone(), shutdown.clone())
                            .await?;
                    println!("Web UI:                  http://{}", server.web_addr);
                    if let Some(https_addr) = server.https_proxy_addr {
                        println!("HTTPS reverse proxy:     https://{https_addr}");
                    }
                    if let Some(http_addr) = server.http_redirect_addr {
                        println!("HTTP -> HTTPS redirect:  http://{http_addr}");
                    }
                    println!("Server SPKI fingerprint: {}", server.spki_fingerprint);
                    if let Some(pw) = &server.generated_admin_password {
                        println!("Initial admin login:    username=admin  password={pw}");
                    }
                    shutdown.cancelled().await;
                    server
                        .shutdown_and_wait(Duration::from_secs(cfg.server.shutdown_grace_secs))
                        .await;
                    Ok(())
                })
            }
        },
        #[cfg(feature = "client")]
        Command::Client { sub, config } => match sub {
            Some(ClientSubcommand::Check {
                config: sub_cfg,
                target,
            }) => {
                let path = sub_cfg.or(config);
                let cfg = portlink::config::ClientConfig::load(path.as_deref())?;
                init_tracing(cfg.client.log_format);
                let rt = build_runtime(1)?;
                rt.block_on(portlink::client::check::run_client_check(
                    &cfg,
                    target.as_deref(),
                ))
            }
            None => {
                let cfg = portlink::config::ClientConfig::load(config.as_deref())?;
                init_tracing(cfg.client.log_format);
                let rt = build_runtime(cfg.client.worker_threads)?;
                rt.block_on(async move {
                    let shutdown = CancellationToken::new();
                    spawn_signal_handler(shutdown.clone());
                    portlink::client::session::run_client(cfg, shutdown).await?;
                    Ok(())
                })
            }
        },
    }
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match format {
        LogFormat::Pretty => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

fn build_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if worker_threads > 0 {
        builder.worker_threads(worker_threads);
    }
    builder.build()
}

fn spawn_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.cancel();
    });
}
