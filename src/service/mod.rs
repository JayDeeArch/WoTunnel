use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
mod systemd;
#[cfg(target_os = "linux")]
use systemd as imp;

#[cfg(not(any(target_os = "linux", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "linux", windows)))]
use unsupported as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

/// Default name used when registering the OS service.
pub const DEFAULT_SERVICE_NAME: &str = "portlink";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceMode {
    Server,
    Client,
}

impl ServiceMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

impl fmt::Display for ServiceMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ServiceMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "server" => Ok(Self::Server),
            "client" => Ok(Self::Client),
            other => Err(format!(
                "unknown mode '{other}': expected 'server' or 'client'"
            )),
        }
    }
}

/// Register PortLink as an OS service with automatic startup and start it now.
pub fn install(mode: ServiceMode, config: &Path, name: &str) -> Result<()> {
    validate_service_name(name)?;
    let config = resolve_config_path(config)?;
    validate_config(mode, &config)?;
    imp::install(mode, &config, name)
}

/// Stop, disable, and remove the installed service.
pub fn uninstall(name: &str) -> Result<()> {
    validate_service_name(name)?;
    imp::uninstall(name)
}

pub fn start(name: &str) -> Result<()> {
    validate_service_name(name)?;
    imp::start(name)
}

pub fn stop(name: &str) -> Result<()> {
    validate_service_name(name)?;
    imp::stop(name)
}

pub fn restart(name: &str) -> Result<()> {
    validate_service_name(name)?;
    imp::restart(name)
}

pub fn status(name: &str) -> Result<()> {
    validate_service_name(name)?;
    imp::status(name)
}

pub fn validate_service_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));

    if !valid {
        bail!(
            "invalid service name '{name}': use 1-64 ASCII letters, digits, '-', '_' or '.', starting with a letter or digit"
        );
    }
    Ok(())
}

/// Resolve a service config path to an absolute existing file.
pub fn resolve_config_path(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        bail!("config file not found: {}", path.display());
    }
    if !path.is_file() {
        bail!("config path is not a file: {}", path.display());
    }
    std::path::absolute(path)
        .with_context(|| format!("failed to resolve config path {}", path.display()))
}

/// Validate the config for the requested mode before registering the service.
pub fn validate_config(mode: ServiceMode, path: &Path) -> Result<()> {
    match mode {
        ServiceMode::Server => {
            #[cfg(feature = "server")]
            {
                crate::config::ServerConfig::load(Some(path))
                    .with_context(|| format!("invalid server config {}", path.display()))?;
                Ok(())
            }
            #[cfg(not(feature = "server"))]
            {
                let _ = path;
                bail!(
                    "this portlink binary was built without the server feature; use --mode client"
                );
            }
        }
        ServiceMode::Client => {
            #[cfg(feature = "client")]
            {
                crate::config::ClientConfig::load(Some(path))
                    .with_context(|| format!("invalid client config {}", path.display()))?;
                Ok(())
            }
            #[cfg(not(feature = "client"))]
            {
                let _ = path;
                bail!(
                    "this portlink binary was built without the client feature; use --mode server"
                );
            }
        }
    }
}

/// Entry point for `portlink service run`, used by the OS service manager.
///
/// On Windows this blocks in the SCM dispatcher and invokes `run` with a shutdown
/// token that is cancelled when the service is asked to stop or the OS shuts down.
/// On other platforms `run` is simply called with a fresh shutdown token.
pub fn run_service_entry<F>(name: &str, run: F) -> Result<()>
where
    F: FnOnce(CancellationToken) -> Result<()> + Send + 'static,
{
    #[cfg(windows)]
    {
        windows::run_service_entry(name, run)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        run(CancellationToken::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_accept_safe_identifiers() {
        for name in ["portlink", "portlink-client", "PortLink_1", "a.b"] {
            assert!(validate_service_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn service_names_reject_unsafe_values() {
        for name in [
            "",
            " ",
            "-bad",
            "bad name",
            "bad/name",
            "bad;name",
            &"a".repeat(65),
        ] {
            assert!(validate_service_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn mode_parses_case_insensitively() {
        assert_eq!(
            "server".parse::<ServiceMode>().unwrap(),
            ServiceMode::Server
        );
        assert_eq!(
            "CLIENT".parse::<ServiceMode>().unwrap(),
            ServiceMode::Client
        );
        assert!("other".parse::<ServiceMode>().is_err());
    }
}
