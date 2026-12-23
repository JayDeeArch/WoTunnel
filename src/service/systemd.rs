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
         Type=exec\n\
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

type Manager<'a> = dyn FnMut(&[&str]) -> Result<String> + 'a;

fn manager_command(args: &[&str]) -> Result<String> {
    parse_manager_output(args, run_systemctl(args)?)
}

fn parse_manager_output(args: &[&str], output: Output) -> Result<String> {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // Some systemd releases return a nonzero status for a missing unit,
    // even though they provide its properties. Never mistake a bus error
    // or an arbitrary failed command for a missing unit.
    let absent = args.first() == Some(&"show")
        && matches!(output.status.code(), Some(1 | 4))
        && stdout.lines().any(|line| line == "LoadState=not-found")
        && stdout.lines().any(|line| line == "ActiveState=inactive");
    if !absent {
        ensure_success(output, &args.join(" "))?;
    }
    Ok(stdout)
}

#[derive(Debug)]
struct UnitState {
    load: String,
    active: String,
    enabled: String,
}

fn get_state(manager: &mut Manager<'_>, unit: &str) -> Result<UnitState> {
    let response = manager(&[
        "show",
        "--all",
        "--property=LoadState,ActiveState,UnitFileState",
        unit,
    ])?;
    let property = |name| -> Result<String> {
        response
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value.to_owned()))
            .with_context(|| format!("systemctl show did not report {name} for {unit}"))
    };
    let load = property("LoadState")?;
    let active = property("ActiveState")?;
    let enabled = match property("UnitFileState") {
        Ok(value) => value,
        Err(_) if load == "not-found" && active == "inactive" => String::new(),
        Err(error) => return Err(error),
    };
    Ok(UnitState {
        load,
        active,
        enabled,
    })
}

fn check_stopped(manager: &mut Manager<'_>, unit: &str) -> Result<()> {
    let state = get_state(manager, unit)?;
    if !matches!(state.active.as_str(), "inactive" | "failed") {
        bail!("{unit} is still {} after stop", state.active);
    }
    Ok(())
}

#[derive(Debug)]
struct UnitBackup {
    bytes: Vec<u8>,
    mode: u32,
}

fn backup_unit(path: &Path) -> Result<Option<UnitBackup>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    if !metadata.file_type().is_file() {
        bail!(
            "refusing to replace non-regular unit file {}",
            path.display()
        );
    }
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to back up {}", path.display()))?;
    // Refuse to overwrite a service that is not managed by PortLink.
    if !String::from_utf8_lossy(&bytes).contains("Description=PortLink reverse TCP/UDP forwarder") {
        bail!("{} is not a PortLink service unit", path.display());
    }
    Ok(Some(UnitBackup {
        bytes,
        mode: metadata.permissions().mode() & 0o777,
    }))
}

fn write_unit(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = path.parent().context("unit file has no parent directory")?;
    let staged = parent.join(format!(".portlink-unit-{:016x}.tmp", rand::random::<u64>()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .with_context(|| format!("failed to stage {}", path.display()))?;
    let result = (|| -> Result<()> {
        file.write_all(contents)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        std::fs::rename(&staged, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result.with_context(|| format!("failed to write {}", path.display()))
}

fn restore_unit(path: &Path, backup: Option<&UnitBackup>) -> Result<()> {
    if let Some(backup) = backup {
        write_unit(path, &backup.bytes, backup.mode)
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).context("failed to remove the new unit during rollback"),
        }
    }
}

fn install_with(manager: &mut Manager<'_>, path: &Path, contents: &str, name: &str) -> Result<()> {
    let unit = unit_arg(name);
    let backup = backup_unit(path)?;
    let before = get_state(manager, &unit)?;

    if backup.is_none() && (before.load != "not-found" || before.active != "inactive") {
        bail!("{unit} already exists outside the PortLink unit directory");
    }
    if backup.is_some()
        && (!matches!(before.enabled.as_str(), "enabled" | "disabled")
            || !matches!(before.active.as_str(), "active" | "inactive" | "failed"))
    {
        bail!(
            "cannot safely upgrade {unit} with state {} / {}",
            before.enabled,
            before.active
        );
    }

    write_unit(path, contents.as_bytes(), 0o644)?;
    let mut activation_attempted = false;
    let result = (|| -> Result<()> {
        manager(&["daemon-reload"]).context("failed to reload systemd")?;
        activation_attempted = true;
        manager(&["enable", &unit]).context("failed to enable service")?;
        // Unlike enable --now, restart also applies the replacement to a
        // service which was already running before this upgrade.
        manager(&["restart", &unit]).context("failed to start updated service")?;
        let state = get_state(manager, &unit)?;
        if state.active != "active" || state.enabled != "enabled" {
            bail!("{unit} did not become active and enabled");
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut errors = Vec::new();
        let mut record = |result: Result<()>| {
            if let Err(error) = result {
                errors.push(format!("{error:#}"));
            }
        };
        if activation_attempted {
            record(manager(&["stop", &unit]).map(|_| ()));
            let stopped = check_stopped(manager, &unit);
            if stopped.is_err() && backup.is_none() {
                record(stopped);
                bail!(
                    "service setup failed: {error:#}; rollback incomplete, new unit retained: {}",
                    errors.join("; ")
                );
            }
            record(stopped);
            if before.enabled != "enabled" {
                record(manager(&["disable", &unit]).map(|_| ()));
            }
        }
        record(restore_unit(path, backup.as_ref()));
        record(manager(&["daemon-reload"]).map(|_| ()));
        if activation_attempted && backup.is_some() {
            if before.enabled == "enabled" {
                record(manager(&["enable", &unit]).map(|_| ()));
            }
            if before.active == "active" {
                record(manager(&["restart", &unit]).map(|_| ()));
            }
        }
        record((|| -> Result<()> {
            let after = get_state(manager, &unit)?;
            if backup.is_none() {
                if after.load != "not-found" || after.active != "inactive" {
                    bail!("{unit} remains loaded or running after rollback");
                }
            } else if after.enabled != before.enabled
                || (before.active == "active" && after.active != "active")
                || (before.active != "active"
                    && !matches!(after.active.as_str(), "inactive" | "failed"))
            {
                bail!("{unit} did not return to its previous enabled/active state");
            }
            Ok(())
        })());
        if errors.is_empty() {
            return Err(error).context("service setup failed; previous configuration restored");
        }
        bail!(
            "service setup failed: {error:#}; rollback incomplete: {}",
            errors.join("; ")
        );
    }
    Ok(())
}

fn uninstall_with(manager: &mut Manager<'_>, path: &Path, name: &str) -> Result<()> {
    let backup = backup_unit(path)?
        .with_context(|| format!("service '{name}' is not installed ({})", path.display()))?;
    let unit = unit_arg(name);

    manager(&["stop", &unit]).context("failed to stop service; unit retained")?;
    check_stopped(manager, &unit)?;
    manager(&["disable", &unit]).context("failed to disable service; unit retained")?;
    // Check state again after disable, before deleting the unit.
    check_stopped(manager, &unit)?;

    std::fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))?;
    if let Err(error) = manager(&["daemon-reload"]) {
        restore_unit(path, Some(&backup)).with_context(|| {
            format!("failed to reload systemd ({error:#}) and restore the unit")
        })?;
        // The unit has already been stopped and disabled. Leave it in place
        // for inspection or another uninstall attempt, without restarting it.
        manager(&["daemon-reload"]).with_context(|| {
            format!("failed to reload systemd ({error:#}); restored unit reload also failed")
        })?;
        return Err(error).context("uninstall failed; restored the stopped unit file");
    }
    Ok(())
}

pub fn install(mode: ServiceMode, config: &Path, name: &str) -> Result<()> {
    let exe = std::env::current_exe().context("failed to locate the portlink executable")?;
    let unit_path = unit_file(name);
    let contents = render_unit(&exe, mode, config, name)?;
    install_with(&mut manager_command, &unit_path, &contents, name)?;
    println!(
        "Installed and started systemd service '{name}' ({})",
        unit_path.display()
    );
    println!("Status: systemctl status {}", unit_arg(name));
    Ok(())
}

pub fn uninstall(name: &str) -> Result<()> {
    uninstall_with(&mut manager_command, &unit_file(name), name)?;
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

    const OLD_UNIT: &str = "Description=PortLink reverse TCP/UDP forwarder (client)\n";

    fn state(load: &str, active: &str, enabled: &str) -> String {
        format!("LoadState={load}\nActiveState={active}\nUnitFileState={enabled}\n")
    }

    #[test]
    fn missing_unit_exit_is_distinguished_from_manager_failure() {
        use std::os::unix::process::ExitStatusExt;

        let output = |code, stdout: &str| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let absent = "LoadState=not-found\nActiveState=inactive\n";
        for code in [1, 4] {
            let response = parse_manager_output(&["show"], output(code, absent)).unwrap();
            let state = get_state(&mut |_| Ok(response.clone()), "portlink.service").unwrap();
            assert_eq!(state.load, "not-found");
        }
        assert!(parse_manager_output(&["show"], output(1, "Failed to connect to bus")).is_err());
        assert!(parse_manager_output(&["stop"], output(4, absent)).is_err());
    }

    #[test]
    fn install_failure_restores_running_unit() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("portlink.service");
        std::fs::write(&path, OLD_UNIT).unwrap();
        let mut actions = Vec::new();
        let mut restarts = 0;
        let mut stopped = false;
        let mut manager = |args: &[&str]| -> Result<String> {
            actions.push(args[0].to_owned());
            match args[0] {
                "show" => Ok(state(
                    "loaded",
                    if stopped { "inactive" } else { "active" },
                    "enabled",
                )),
                "stop" => {
                    stopped = true;
                    Ok(String::new())
                }
                "restart" => {
                    restarts += 1;
                    if restarts == 1 {
                        bail!("simulated startup failure");
                    }
                    stopped = false;
                    Ok(String::new())
                }
                _ => Ok(String::new()),
            }
        };
        let error = install_with(&mut manager, &path, "new unit", "portlink").unwrap_err();
        assert!(format!("{error:#}").contains("previous configuration restored"));
        assert_eq!(std::fs::read_to_string(path).unwrap(), OLD_UNIT);
        assert_eq!(
            actions,
            [
                "show",
                "daemon-reload",
                "enable",
                "restart",
                "stop",
                "show",
                "daemon-reload",
                "enable",
                "restart",
                "show",
            ]
        );
    }

    #[test]
    fn failed_upgrade_keeps_previously_disabled_unit_stopped() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("portlink.service");
        std::fs::write(&path, OLD_UNIT).unwrap();
        let mut enabled = false;
        let mut restarted = 0;
        let mut manager = |args: &[&str]| -> Result<String> {
            match args[0] {
                "show" => Ok(state(
                    "loaded",
                    "inactive",
                    if enabled { "enabled" } else { "disabled" },
                )),
                "enable" => {
                    enabled = true;
                    Ok(String::new())
                }
                "disable" => {
                    enabled = false;
                    Ok(String::new())
                }
                "restart" => {
                    restarted += 1;
                    bail!("simulated startup failure");
                }
                _ => Ok(String::new()),
            }
        };
        let error = install_with(&mut manager, &path, "new unit", "portlink").unwrap_err();
        assert!(format!("{error:#}").contains("previous configuration restored"));
        assert!(!enabled);
        assert_eq!(restarted, 1);
        assert_eq!(std::fs::read_to_string(path).unwrap(), OLD_UNIT);
    }

    #[test]
    fn reload_failure_removes_fresh_unit() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("portlink.service");
        let mut reloads = 0;
        let mut manager = |args: &[&str]| -> Result<String> {
            match args[0] {
                "show" => Ok(state("not-found", "inactive", "")),
                "daemon-reload" => {
                    reloads += 1;
                    if reloads == 1 {
                        bail!("simulated reload failure");
                    }
                    Ok(String::new())
                }
                _ => panic!("unexpected manager action"),
            }
        };
        assert!(install_with(&mut manager, &path, "new unit", "portlink").is_err());
        assert!(!path.exists());
        assert_eq!(reloads, 2);
    }

    #[test]
    fn uninstall_does_not_remove_a_service_that_remains_active() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("portlink.service");
        std::fs::write(&path, OLD_UNIT).unwrap();
        let mut manager = |args: &[&str]| -> Result<String> {
            match args[0] {
                "stop" => Ok(String::new()),
                "show" => Ok(state("loaded", "active", "enabled")),
                _ => panic!("must not disable or remove an active unit"),
            }
        };
        assert!(uninstall_with(&mut manager, &path, "portlink").is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), OLD_UNIT);
    }

    #[test]
    fn uninstall_does_not_remove_a_service_that_cannot_be_disabled() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("portlink.service");
        std::fs::write(&path, OLD_UNIT).unwrap();
        let mut manager = |args: &[&str]| -> Result<String> {
            match args[0] {
                "stop" => Ok(String::new()),
                "show" => Ok(state("loaded", "inactive", "enabled")),
                "disable" => bail!("simulated disable failure"),
                _ => panic!("must not reload a failed uninstall"),
            }
        };
        assert!(uninstall_with(&mut manager, &path, "portlink").is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), OLD_UNIT);
    }
}
