use std::process::{Command, Output};

fn check_config(mode: &str, config: &str, strict: bool) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_portlink"));
    command.args(["config-check", "--mode", mode, "--config"]);
    command.arg(path);
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("PORTLINK_")) {
        command.env_remove(name);
    }
    if strict {
        command.arg("--strict");
    }
    command.output().unwrap()
}

fn assert_unknown_key(mode: &str, config: &str, key: &str) {
    let default = check_config(mode, config, false);
    let warning = String::from_utf8_lossy(&default.stderr);
    assert!(default.status.success(), "{warning}");
    assert!(
        warning.contains("warning:") && warning.contains(key),
        "{warning}"
    );
    assert!(!warning.contains("never-print-me"));

    let strict = check_config(mode, config, true);
    let error = String::from_utf8_lossy(&strict.stderr);
    assert!(!strict.status.success());
    assert!(
        error.contains("unknown TOML keys") && error.contains(key),
        "{error}"
    );
    assert!(!error.contains("never-print-me"));
}

#[cfg(feature = "client")]
#[test]
fn config_check_reports_client_nested_unknown_keys() {
    let valid = "[client]\ntoken = \"plk_test_1234567890123456\"\n";
    assert!(check_config("client", valid, true).status.success());
    assert_unknown_key(
        "client",
        &format!("{valid}dial_timout_secs = \"never-print-me\"\n"),
        "dial_timout_secs",
    );
}

#[cfg(feature = "server")]
#[test]
fn config_check_reports_server_array_entry_unknown_keys() {
    let valid =
        "[[clients]]\nid = \"test\"\nname = \"test\"\ntoken = \"plk_test_1234567890123456\"\n";
    assert!(check_config("server", valid, true).status.success());
    assert_unknown_key(
        "server",
        &format!("{valid}enabld = \"never-print-me\"\n"),
        "enabld",
    );
}

#[cfg(feature = "server")]
#[test]
fn config_check_reports_server_nested_tls_unknown_keys() {
    let valid =
        "[https_proxy.tls]\nmode = \"files\"\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"\n";
    assert!(check_config("server", valid, true).status.success());
    assert_unknown_key(
        "server",
        &format!("{valid}cert_pasth = \"never-print-me\"\n"),
        "cert_pasth",
    );
}
