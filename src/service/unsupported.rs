use std::path::Path;

use anyhow::Result;

use super::ServiceMode;

fn unsupported() -> anyhow::Error {
    anyhow::anyhow!("service management is only supported on Linux (systemd) and Windows")
}

pub fn install(_mode: ServiceMode, _config: &Path, _name: &str) -> Result<()> {
    Err(unsupported())
}

pub fn uninstall(_name: &str) -> Result<()> {
    Err(unsupported())
}

pub fn start(_name: &str) -> Result<()> {
    Err(unsupported())
}

pub fn stop(_name: &str) -> Result<()> {
    Err(unsupported())
}

pub fn restart(_name: &str) -> Result<()> {
    Err(unsupported())
}

pub fn status(_name: &str) -> Result<()> {
    Err(unsupported())
}
