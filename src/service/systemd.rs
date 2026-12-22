use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context, Result, bail};

use super::ServiceMode;

const SYSTEMD_UNIT_DIR: &str = "/etc/systemd/system";

fn unit_file(name: &str) -> PathBuf {
    Path::new(SYSTEMD_UNIT_DIR).join(format!("{name}.service"))
}

fn unit_arg(name: &str) -> String {
    format!("{name}.service")
}

fn systemd_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unit_path_text(path: &Path) -> Result<&str> {
    let path = path
        .to_str()
        .context("systemd service paths must be UTF-8")?;
    if path.chars().any(char::is_control) {
        bail!("systemd service paths must not contain control characters");
    }
    Ok(path)
}

fn render_unit(exe: &Path, mode: ServiceMode, config: &Path, name: &str) -> Result<String> {
    let exe = unit_path_text(exe)?;
    let config = unit_path_text(config)?;
    let workdir = config
        .rsplit_once('/')
        .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
        .unwrap_or("/");
    // WorkingDirectory= does not accept quotes; escape only specifier expansion.
    let workdir = workdir.replace('%', "%%");
    let cmd = format!(
        "{} service run --mode {} --config {} --name {}",
        systemd_quote(exe),
        mode.as_str(),
        systemd_quote(config),
        systemd_quote(name),
    );
    let capabilities = if mode == ServiceMode::Server {
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
    } else {
        ""
    };

    Ok(format!(
        "[Unit]\n\
         Description=PortLink reverse TCP/UDP forwarder ({mode})\n\
         Documentation=https://github.com/JayDeeArch/portlink\n\
         Wants=network-online.target\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={cmd}\n\
         WorkingDirectory={workdir}\n\
         Restart=always\n\
         RestartSec=2\n\
         LimitNOFILE=1048576\n\
         {capabilities}\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

fn run_systemctl(args: &[&str]) -> Result<Output> {
    Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed to run systemctl {}", args.join(" ")))
}

fn ensure_success(output: Output, action: &str) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    if detail.is_empty() {
        bail!("systemctl {action} failed with status {}", output.status);
    }
    bail!("systemctl {action} failed: {detail}");
}

pub fn install(mode: ServiceMode, config: &Path, name: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().context("failed to locate the portlink executable")?;
    let unit_path = unit_file(name);
    let contents = render_unit(&exe, mode, config, name)?;

    std::fs::write(&unit_path, contents).with_context(|| {
        format!(
            "failed to write {}; run this command as root (for example with sudo)",
            unit_path.display()
        )
    })?;
    std::fs::set_permissions(&unit_path, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("failed to set permissions on {}", unit_path.display()))?;

    run_systemctl(&["daemon-reload"])
        .and_then(|o| ensure_success(o, "daemon-reload"))
        .context("failed to reload systemd after installing the service")?;
    run_systemctl(&["enable", "--now", &unit_arg(name)])
        .and_then(|o| ensure_success(o, "enable --now"))
        .with_context(|| format!("failed to enable and start service '{name}'"))?;

    println!(
        "Installed and started systemd service '{name}' ({})",
        unit_path.display()
    );
    println!("Status: systemctl status {}", unit_arg(name));
    Ok(())
}

pub fn uninstall(name: &str) -> Result<()> {
    let unit_path = unit_file(name);
    if !unit_path.exists() {
        bail!(
            "service '{name}' is not installed ({} was not found)",
            unit_path.display()
        );
    }

    // Best-effort stop/disable; still remove the unit file afterwards.
    if let Ok(output) = run_systemctl(&["disable", "--now", &unit_arg(name)])
        && !output.status.success()
    {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if !detail.is_empty() {
            eprintln!("warning: systemctl disable --now failed: {detail}");
        }
    }

    std::fs::remove_file(&unit_path).with_context(|| {
        format!(
            "failed to remove {}; run this command as root (for example with sudo)",
            unit_path.display()
        )
    })?;
    run_systemctl(&["daemon-reload"])
        .and_then(|o| ensure_success(o, "daemon-reload"))
        .context("failed to reload systemd after removing the service")?;

    println!("Removed systemd service '{name}'");
    Ok(())
}

pub fn start(name: &str) -> Result<()> {
    let output = run_systemctl(&["start", &unit_arg(name)])?;
    ensure_success(output, &format!("start {}", unit_arg(name)))?;
    println!("Started service '{name}'");
    Ok(())
}

pub fn stop(name: &str) -> Result<()> {
    let output = run_systemctl(&["stop", &unit_arg(name)])?;
    ensure_success(output, &format!("stop {}", unit_arg(name)))?;
    println!("Stopped service '{name}'");
    Ok(())
}

pub fn restart(name: &str) -> Result<()> {
    let output = run_systemctl(&["restart", &unit_arg(name)])?;
    ensure_success(output, &format!("restart {}", unit_arg(name)))?;
    println!("Restarted service '{name}'");
    Ok(())
}

pub fn status(name: &str) -> Result<()> {
    let output = run_systemctl(&["status", "--no-pager", &unit_arg(name)])?;
    use std::io::Write;
    let _ = std::io::stdout().write_all(&output.stdout);
    let _ = std::io::stderr().write_all(&output.stderr);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_contains_expected_fields() {
        let unit = render_unit(
            Path::new("/usr/local/bin/portlink"),
            ServiceMode::Server,
            Path::new("/etc/portlink/server.toml"),
            "portlink",
        )
        .unwrap();
        assert!(unit.contains("ExecStart=\"/usr/local/bin/portlink\" service run --mode server"));
        assert!(unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("WorkingDirectory=/etc/portlink"));
        assert!(!unit.contains("WorkingDirectory=\""));
    }

    #[test]
    fn unit_rejects_control_characters_in_paths() {
        assert!(
            render_unit(
                Path::new("/usr/local/bin/portlink"),
                ServiceMode::Client,
                Path::new("/etc/portlink\nclient.toml"),
                "portlink",
            )
            .is_err()
        );
    }

    #[test]
    fn systemd_quote_escapes_specifiers_and_spaces() {
        let quoted = systemd_quote("/opt/My App/100% $x\"y");
        assert_eq!(quoted, "\"/opt/My App/100%% $$x\\\"y\"");
    }
}
