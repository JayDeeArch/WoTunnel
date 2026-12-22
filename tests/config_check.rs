use std::process::Command;

fn config_check() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_portlink"));
    command.arg("config-check");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PORTLINK_") {
            command.env_remove(name);
        }
    }
    command
}

#[cfg(feature = "server")]
#[test]
fn server_check_reports_valid_without_starting_or_creating_state() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("server config.toml");
    std::fs::write(&config, "[server]\ndata_dir = 'state'\n").unwrap();

    let output = config_check()
        .args(["--mode", "server", "--config"])
        .arg(&config)
        .current_dir(temp.path())
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Valid server configuration"));
    assert!(stdout.contains("server config.toml"));
    assert!(!temp.path().join("state").exists());
}

#[cfg(feature = "client")]
#[test]
fn client_check_validates_environment_overrides_and_reports_failure() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("client.toml");
    std::fs::write(
        &config,
        "[client]\nserver = '127.0.0.1:1'\ntoken = 'plk_Test_0123456789abcdef'\n",
    )
    .unwrap();

    let output = config_check()
        .args(["--mode", "client", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Valid client configuration"));

    let output = config_check()
        .args(["--mode", "client", "--config"])
        .arg(&config)
        .env("PORTLINK_SERVER", "")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("client.server cannot be empty"));
}

#[test]
fn missing_config_reports_the_path_and_exits_nonzero() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("missing.toml");
    let output = config_check()
        .args(["--mode", "server", "--config"])
        .arg(config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("config file not found"));
    assert!(stderr.contains("missing.toml"));
}

#[cfg(feature = "server")]
#[test]
fn server_check_rejects_conflicting_listeners_without_creating_state() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("server.toml");
    std::fs::write(
        &config,
        "[server]\ncontrol_bind = '0.0.0.0:7000'\ndata_dir = 'state'\n[web]\nbind = '127.0.0.1:7000'\n",
    )
    .unwrap();
    let output = config_check()
        .args(["--mode", "server", "--config"])
        .arg(&config)
        .current_dir(temp.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("conflicts with"));
    assert!(!temp.path().join("state").exists());
}
