#![cfg(feature = "server")]

use portlink::config::generate_client_token;
use rusqlite::Connection;
use std::fs;
use std::path::Path;
use std::process::Command;

fn run(config: &Path) -> Vec<serde_json::Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_portlink"))
        .args(["server", "preview-config", "--config"])
        .arg(config)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn write_config(config: &Path, data: &Path, token: &str) {
    fs::write(
        config,
        format!(
            r#"[server]
data_dir = "{}"

[[clients]]
id = "testclient"
name = "new-name"
token = "{token}"

[[forwards]]
id = "rule"
client_id = "testclient"
proto = "tcp"
bind_addr = "127.0.0.1"
public_port = 8080
target_host = "127.0.0.1"
target_port = 8081

[[https_routes]]
id = "route"
client_id = "testclient"
hostname = "app.example.com"
target_host = "127.0.0.1"
target_port = 8000
"#,
            data.display()
        ),
    )
    .unwrap();
}

#[test]
fn preview_config_reports_drift_without_mutation_or_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    fs::create_dir(&data).unwrap();
    let config = temp.path().join("server.toml");
    let token = generate_client_token("testclient").unwrap();
    write_config(&config, &data, &token);
    let path = data.join("portlink.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../migrations/0002_https_routes.sql"))
            .unwrap();
        conn.execute_batch(
            "INSERT INTO schema_migrations VALUES (1, 0), (2, 0);
             INSERT INTO clients (id, name, token_hash, created_at)
                 VALUES ('testclient', 'old-name', zeroblob(32), 0);
             INSERT INTO forwards (id, client_id, name, proto, bind_addr, public_port,
                                   target_host, target_port, created_at)
                 VALUES ('rule', 'testclient', 'rule', 'tcp', '127.0.0.1', 8080,
                         '127.0.0.1', 8082, 0),
                        ('db-only', 'testclient', 'db-only', 'tcp', '127.0.0.1', 8083,
                         '127.0.0.1', 8082, 0);",
        )
        .unwrap();
    }
    let before = fs::read(&path).unwrap();
    let rows = run(&config);
    let find = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap();
    assert_eq!(find("testclient")["disposition"], "startup_updates");
    assert!(
        find("testclient")["differing_fields"]
            .to_string()
            .contains("token")
    );
    assert_eq!(find("rule")["disposition"], "database_rule_preserved");
    assert!(
        find("rule")["differing_fields"]
            .to_string()
            .contains("target_port")
    );
    assert_eq!(find("db-only")["disposition"], "database_only_preserved");
    assert_eq!(find("route")["disposition"], "startup_inserts");
    assert!(!serde_json::to_string(&rows).unwrap().contains(&token));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!data.join("cert.pem").exists());
}

#[test]
fn preview_missing_db_does_not_create_state() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("absent");
    let config = temp.path().join("server.toml");
    let token = generate_client_token("testclient").unwrap();
    write_config(&config, &data, &token);
    let rows = run(&config);
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|row| row["disposition"] == "startup_inserts")
    );
    assert!(!data.exists());
}
