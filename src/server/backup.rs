//! Offline snapshot and recovery of SQLite and managed TLS identities.
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

const DB_NAME: &str = "portlink.db";
const TLS_PAIRS: [(&str, &str); 2] = [("cert.pem", "key.pem"), ("https_cert.pem", "https_key.pem")];
const INCOMPLETE: &str = ".portlink-incomplete";
const MAX_PEM_BYTES: u64 = 16 * 1024 * 1024;

fn regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => bail!("expected a regular file, not a symlink or special file"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn new_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn open_snapshot(path: &Path) -> Result<Connection> {
    ensure!(regular_file(path)?, "database file is missing");
    for suffix in ["-wal", "-shm", "-journal"] {
        regular_file(&path.with_file_name(format!("{DB_NAME}{suffix}")))?;
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| anyhow::anyhow!("could not open SQLite database read-only"))?;
    conn.execute_batch("PRAGMA trusted_schema = OFF;")
        .map_err(|_| anyhow::anyhow!("could not configure SQLite snapshot connection"))?;
    Ok(conn)
}

fn validate_db(conn: &Connection) -> Result<()> {
    // Don't include raw SQLite diagnostics, which may contain data from the database.
    let check = || -> rusqlite::Result<bool> {
        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let mut fk = conn.prepare("PRAGMA foreign_key_check")?;
        if integrity != "ok" || fk.exists([])? {
            return Ok(false);
        }
        let version: i64 =
            conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })?;
        if !(1..=crate::server::store::LATEST_SCHEMA_VERSION).contains(&version) {
            return Ok(false);
        }
        for table in [
            "clients",
            "forwards",
            "admin_users",
            "audit_log",
            "settings",
            "traffic_hourly",
        ] {
            if !conn
                .prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1")?
                .exists([table])?
            {
                return Ok(false);
            }
        }
        if version >= 2
            && !conn
                .prepare(
                    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'https_routes'",
                )?
                .exists([])?
        {
            return Ok(false);
        }
        Ok(true)
    };
    ensure!(
        check().unwrap_or(false),
        "database integrity, foreign keys, or schema validation failed"
    );
    Ok(())
}

fn read_pem(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::metadata(path)?.len() <= MAX_PEM_BYTES,
        "TLS identity file exceeds size limit"
    );
    Ok(fs::read(path)?)
}

fn validate_tls(cert: &[u8], key: &[u8]) -> Result<()> {
    let certs = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("invalid TLS certificate PEM"))?;
    let key = PrivateKeyDer::from_pem_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid TLS private key PEM"))?;
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| anyhow::anyhow!("invalid TLS configuration"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| anyhow::anyhow!("TLS certificate and key validation failed"))?;
    Ok(())
}

fn copy_validated_snapshot(source: &Path, destination: &Path, external_tls: bool) -> Result<()> {
    let conn = open_snapshot(&source.join(DB_NAME))?;
    validate_db(&conn)?;

    for (index, (cert_name, key_name)) in TLS_PAIRS.into_iter().enumerate() {
        let cert_path = source.join(cert_name);
        let key_path = source.join(key_name);
        match (regular_file(&cert_path)?, regular_file(&key_path)?) {
            (false, false) if index != 0 || external_tls => continue,
            (true, true) => {}
            _ => bail!("TLS identity is missing or incomplete"),
        }
        let cert = read_pem(&cert_path)?;
        let key = read_pem(&key_path)?;
        validate_tls(&cert, &key)?;
        for (name, bytes) in [(key_name, key), (cert_name, cert)] {
            let mut file = new_private_file(&destination.join(name))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
    }

    // VACUUM INTO uses a SQLite-consistent snapshot, including committed WAL data.
    // Precreate the empty target with restrictive permissions.
    let target = destination.join(DB_NAME);
    drop(new_private_file(&target)?);
    let target_str = target.to_str().context("destination path is not UTF-8")?;
    conn.execute("VACUUM INTO ?1", [target_str])
        .map_err(|_| anyhow::anyhow!("SQLite snapshot failed"))?;
    validate_db(&open_snapshot(&target)?)?;
    File::open(target)?.sync_all()?;
    #[cfg(unix)]
    {
        File::open(destination)?.sync_all()?;
        File::open(
            destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
    }
    Ok(())
}

/// Refuse to read or start from an interrupted backup/restore.
pub fn ensure_complete(directory: &Path) -> Result<()> {
    match fs::symlink_metadata(directory.join(INCOMPLETE)) {
        Ok(_) => bail!("incomplete backup or restore; do not use this directory"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Make a validated snapshot in a newly-created directory. The caller must stop
/// PortLink before running backup or restore. External TLS files and config
/// files are intentionally outside this operation.
pub fn copy_state(source: &Path, destination: &Path, external_tls: bool) -> Result<()> {
    ensure!(
        fs::symlink_metadata(source)?.is_dir(),
        "source must be a real directory"
    );
    ensure_complete(source)?;
    create_private_dir(destination).context("destination must be a new directory")?;
    let marker = destination.join(INCOMPLETE);
    new_private_file(&marker)?.sync_all()?;
    #[cfg(unix)]
    File::open(destination)?.sync_all()?;
    copy_validated_snapshot(source, destination, external_tls)?;
    fs::remove_file(marker)?;
    #[cfg(unix)]
    File::open(destination)?.sync_all()?;
    Ok(())
}
