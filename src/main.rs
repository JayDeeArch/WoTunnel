#![forbid(unsafe_code)]

use anyhow::Context;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
#[cfg(feature = "server")]
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use portlink::config::LogFormat;
use portlink::service::{DEFAULT_SERVICE_NAME, ServiceMode};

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
    /// Install, control, or run PortLink as an OS service
    Service {
        #[command(subcommand)]
        sub: ServiceSubcommand,
    },
    /// Validate a server or client TOML file without starting PortLink
    ConfigCheck {
        /// Component whose configuration is being checked
        #[arg(long, value_enum)]
        mode: ModeArg,
        /// Path to server.toml or client.toml
        #[arg(short, long)]
        config: PathBuf,
        /// Reject unknown TOML keys instead of warning
        #[arg(long)]
        strict: bool,
    },
    /// Back up a stopped server's SQLite database and managed TLS identity
    #[cfg(feature = "server")]
    Backup {
        /// Existing server data directory
        #[arg(long)]
        from: PathBuf,
        /// New backup directory (must not exist)
        #[arg(long)]
        to: PathBuf,
        /// Allow missing managed control identity when using external TLS files
        #[arg(long)]
        external_tls: bool,
    },
    /// Restore a backup to a new offline server data directory
    #[cfg(feature = "server")]
    Restore {
        /// Existing backup directory
        #[arg(long)]
        from: PathBuf,
        /// New data directory (must not exist)
        #[arg(long)]
        to: PathBuf,
        /// Allow missing managed control identity when using external TLS files
        #[arg(long)]
        external_tls: bool,
    },
    /// Print build version, protocol version, and enabled features
    Version,
}

#[cfg(feature = "server")]
#[derive(Debug, Subcommand)]
enum ServerSubcommand {
    /// Preview static config reconciliation without changing SQLite or starting listeners
    PreviewConfig {
        /// Path to server.toml
        #[arg(short, long, env = "PORTLINK_SERVER_CONFIG")]
        config: PathBuf,
    },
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

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ModeArg {
    Server,
    Client,
}

impl From<ModeArg> for ServiceMode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Server => ServiceMode::Server,
            ModeArg::Client => ServiceMode::Client,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ServiceSubcommand {
    /// Install PortLink as an OS service, enable startup at boot, and start it
    Install {
        /// Component to run: server or client
        #[arg(long, value_enum)]
        mode: ModeArg,
        /// Path to server.toml or client.toml
        #[arg(short, long, env = "PORTLINK_SERVICE_CONFIG")]
        config: PathBuf,
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Stop, disable, and remove the installed service
    Uninstall {
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Start the installed service
    Start {
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Stop the installed service
    Stop {
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Restart the installed service
    Restart {
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Show the installed service status
    Status {
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// OS service entry point used by the installed service
    #[command(hide = true)]
    Run {
        /// Component to run: server or client
        #[arg(long, value_enum)]
        mode: ModeArg,
        /// Path to server.toml or client.toml
        #[arg(short, long, env = "PORTLINK_SERVICE_CONFIG")]
        config: PathBuf,
        /// Service name
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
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
        Command::Service { sub } => handle_service(sub),
        #[cfg(feature = "server")]
        Command::Backup {
            from,
            to,
            external_tls,
        } => {
            portlink::server::backup::copy_state(&from, &to, external_tls)?;
            println!("Backup validated successfully. Keep it private.");
            Ok(())
        }
        #[cfg(feature = "server")]
        Command::Restore {
            from,
            to,
            external_tls,
        } => {
            portlink::server::backup::copy_state(&from, &to, external_tls)?;
            println!(
                "Restore validated successfully. Configure the new data directory before starting."
            );
            Ok(())
        }
        Command::ConfigCheck {
            mode,
            config,
            strict,
        } => {
            let mode = ServiceMode::from(mode);
            let config = portlink::service::resolve_config_path(&config)?;
            if strict {
                match mode {
                    #[cfg(feature = "server")]
                    ServiceMode::Server => {
                        portlink::config::ServerConfig::load_with_strict(Some(&config), true)?;
                    }
                    #[cfg(feature = "client")]
                    ServiceMode::Client => {
                        portlink::config::ClientConfig::load_with_strict(Some(&config), true)?;
                    }
                    #[cfg(not(all(feature = "server", feature = "client")))]
                    _ => portlink::service::validate_config(mode, &config)?,
                }
            } else {
                portlink::service::validate_config(mode, &config)?;
            }
            println!("Valid {mode} configuration: {}", config.display());
            Ok(())
        }
        #[cfg(feature = "server")]
        Command::Server {
            sub,
            config,
            print_fingerprint,
        } => match sub {
            Some(ServerSubcommand::PreviewConfig { config }) => {
                let cfg = portlink::config::ServerConfig::load(Some(&config))
                    .map_err(|_| anyhow::anyhow!("could not load valid server configuration"))?;
                let preview = portlink::server::preview::preview(&cfg)?;
                println!("{}", serde_json::to_string_pretty(&preview)?);
                Ok(())
            }
            Some(ServerSubcommand::ResetPassword {
                config: sub_cfg,
                username,
                password,
            }) => {
                let path = sub_cfg.or(config);
                let cfg = portlink::config::ServerConfig::load(path.as_deref())?;
                portlink::server::backup::ensure_complete(&cfg.server.data_dir)?;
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
                portlink::server::backup::ensure_complete(&cfg.server.data_dir)?;
                if print_fingerprint {
                    let mat = portlink::transport::tls_yamux::load_or_generate_server_tls(
                        &cfg.tls,
                        &cfg.server.data_dir,
                    )?;
                    println!("{}", mat.spki_fingerprint);
                    return Ok(());
                }
                run_server(cfg, CancellationToken::new(), true)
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
                run_client(cfg, CancellationToken::new(), true)
            }
        },
    }
}

fn handle_service(sub: ServiceSubcommand) -> anyhow::Result<()> {
    match sub {
        ServiceSubcommand::Install { mode, config, name } => {
            portlink::service::install(mode.into(), &config, &name)
        }
        ServiceSubcommand::Uninstall { name } => portlink::service::uninstall(&name),
        ServiceSubcommand::Start { name } => portlink::service::start(&name),
        ServiceSubcommand::Stop { name } => portlink::service::stop(&name),
        ServiceSubcommand::Restart { name } => portlink::service::restart(&name),
        ServiceSubcommand::Status { name } => portlink::service::status(&name),
        ServiceSubcommand::Run { mode, config, name } => {
            let mode = mode.into();
            let config_path = portlink::service::resolve_config_path(&config)?;
            portlink::service::validate_config(mode, &config_path)?;
            if let Some(parent) = config_path.parent() {
                std::env::set_current_dir(parent).with_context(|| {
                    format!("failed to set working directory to {}", parent.display())
                })?;
            }
            portlink::service::run_service_entry(&name, move |shutdown| {
                run_configured(mode, &config_path, shutdown, cfg!(not(windows)))
            })
        }
    }
}

fn run_configured(
    mode: ServiceMode,
    config_path: &Path,
    shutdown: CancellationToken,
    handle_signals: bool,
) -> anyhow::Result<()> {
    match mode {
        ServiceMode::Server => {
            #[cfg(feature = "server")]
            {
                let cfg = portlink::config::ServerConfig::load(Some(config_path))?;
                run_server(cfg, shutdown, handle_signals)
            }
            #[cfg(not(feature = "server"))]
            {
                let _ = (config_path, shutdown, handle_signals);
                anyhow::bail!("this portlink binary was built without the server feature")
            }
        }
        ServiceMode::Client => {
            #[cfg(feature = "client")]
            {
                let cfg = portlink::config::ClientConfig::load(Some(config_path))?;
                run_client(cfg, shutdown, handle_signals)
            }
            #[cfg(not(feature = "client"))]
            {
                let _ = (config_path, shutdown, handle_signals);
                anyhow::bail!("this portlink binary was built without the client feature")
            }
        }
    }
}

#[cfg(feature = "server")]
fn run_server(
    cfg: portlink::config::ServerConfig,
    shutdown: CancellationToken,
    handle_signals: bool,
) -> anyhow::Result<()> {
    init_tracing(cfg.server.log_format);
    let grace = Duration::from_secs(cfg.server.shutdown_grace_secs);
    let rt = build_runtime(cfg.server.worker_threads)?;
    rt.block_on(async move {
        if handle_signals {
            spawn_signal_handler(shutdown.clone());
        }
        let server = portlink::server::RunningServer::start(cfg, shutdown.clone()).await?;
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
        let critical_failure = server.critical_failure();
        server.shutdown_and_wait(grace).await;
        if critical_failure {
            anyhow::bail!("server stopped after a critical listener failure");
        }
        Ok(())
    })
}

#[cfg(feature = "client")]
fn run_client(
    cfg: portlink::config::ClientConfig,
    shutdown: CancellationToken,
    handle_signals: bool,
) -> anyhow::Result<()> {
    init_tracing(cfg.client.log_format);
    let rt = build_runtime(cfg.client.worker_threads)?;
    rt.block_on(async move {
        if handle_signals {
            spawn_signal_handler(shutdown.clone());
        }
        portlink::client::session::run_client(cfg, shutdown).await?;
        Ok(())
    })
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
