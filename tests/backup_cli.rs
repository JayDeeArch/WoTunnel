#![cfg(feature = "server")]

use rusqlite::Connection;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn fixture(root: &Path) {
    fs::create_dir(root).unwrap();
    let db = Connection::open(root.join("portlink.db")).unwrap();
    db.execute_batch(include_str!("../migrations/0001_init.sql"))
        .unwrap();
    db.execute_batch(include_str!("../migrations/0002_https_routes.sql"))
        .unwrap();
    db.execute_batch(
        "INSERT INTO schema_migrations VALUES (1, 0), (2, 0);
         INSERT INTO admin_users (username, password_hash, created_at)
         VALUES ('admin', 'test-sensitive-hash', 0);",
    )
    .unwrap();
    let tls = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    fs::write(root.join("cert.pem"), tls.cert.pem()).unwrap();
    fs::write(root.join("key.pem"), tls.key_pair.serialize_pem()).unwrap();
}

fn run(operation: &str, from: &Path, to: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_portlink"))
        .arg(operation)
        .arg("--from")
        .arg(from)
        .arg("--to")
        .arg(to)
        .args(flags)
        .output()
        .unwrap()
}

#[test]
fn cli_backup_restore_roundtrip_preserves_identity_and_database() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let backup = temp.path().join("backup");
    let restored = temp.path().join("restored");
    fixture(&source);
    let output = run("backup", &source, &backup, &[]);
    assert!(output.status.success(), "{:?}", output);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("test-sensitive-hash"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE KEY"));
    let output = run("restore", &backup, &restored, &[]);
    assert!(output.status.success(), "{:?}", output);
    for filename in ["cert.pem", "key.pem"] {
        assert_eq!(
            fs::read(source.join(filename)).unwrap(),
            fs::read(restored.join(filename)).unwrap()
        );
    }
    let db = Connection::open(restored.join("portlink.db")).unwrap();
    let hash: String = db
        .query_row("SELECT password_hash FROM admin_users", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(hash, "test-sensitive-hash");
    assert!(!run("restore", &backup, &restored, &[]).status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&backup, &restored] {
            assert_eq!(fs::metadata(dir).unwrap().permissions().mode() & 0o077, 0);
            for name in ["portlink.db", "cert.pem", "key.pem"] {
                assert_eq!(
                    fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o077,
                    0
                );
            }
        }
    }
}

#[test]
fn backup_refuses_invalid_identity_and_incompatible_schema() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let backup = temp.path().join("backup");
    fixture(&source);
    let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    fs::write(source.join("key.pem"), other.key_pair.serialize_pem()).unwrap();
    assert!(!run("backup", &source, &backup, &[]).status.success());
    assert!(backup.join(".portlink-incomplete").exists());
    let refused = temp.path().join("refused");
    assert!(!run("restore", &backup, &refused, &[]).status.success());
    assert!(!refused.exists());
    let backup = temp.path().join("backup-2");
    fs::remove_file(source.join("cert.pem")).unwrap();
    fs::remove_file(source.join("key.pem")).unwrap();
    assert!(!run("backup", &source, &backup, &[]).status.success());
    assert!(backup.join(".portlink-incomplete").exists());
    let backup = temp.path().join("backup-3");
    assert!(
        run("backup", &source, &backup, &["--external-tls"])
            .status
            .success()
    );
    let future_db = Connection::open(source.join("portlink.db")).unwrap();
    future_db
        .execute("INSERT INTO schema_migrations VALUES (999, 0)", [])
        .unwrap();
    let invalid = temp.path().join("invalid");
    assert!(
        !run("backup", &source, &invalid, &["--external-tls"])
            .status
            .success()
    );
    assert!(invalid.join(".portlink-incomplete").exists());
}

#[test]
fn backup_includes_committed_wal_data() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let backup = temp.path().join("backup");
    fixture(&source);
    let writer = Connection::open(source.join("portlink.db")).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             INSERT INTO admin_users (username, password_hash, created_at)
             VALUES ('wal-admin', 'wal-hash', 0);",
        )
        .unwrap();
    assert!(source.join("portlink.db-wal").metadata().unwrap().len() > 0);
    // Keep an idle fixture connection open so SQLite has not checkpointed the WAL.
    let output = run("backup", &source, &backup, &[]);
    assert!(output.status.success(), "{:?}", output);
    let snapshot = Connection::open(backup.join("portlink.db")).unwrap();
    let count: i64 = snapshot
        .query_row(
            "SELECT COUNT(*) FROM admin_users WHERE username = 'wal-admin'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}
