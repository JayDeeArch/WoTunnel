use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

use crate::common::unix_timestamp_secs;
use crate::config::{
    StaticClientConfig, StaticForwardConfig, StaticHttpsRouteConfig, generate_client_token,
    hash_token, normalize_and_validate_hostname,
};
use crate::proto::{DEFAULT_UDP_IDLE_SECS, Proto, ProxyProtocol, Rule};

#[derive(Debug, Clone)]
pub struct ClientRow {
    pub id: String,
    pub name: String,
    pub token_hash: [u8; 32],
    pub enabled: bool,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ForwardRow {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub proto: Proto,
    pub bind_addr: IpAddr,
    pub public_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub allow_cidrs: Vec<IpNet>,
    pub max_conns: u32,
    pub udp_idle_secs: u32,
    pub unbind_when_offline: bool,
    pub enabled: bool,
    pub created_at: i64,
}

impl ForwardRow {
    pub fn to_wire_rule(&self) -> Rule {
        Rule {
            id: self.id.clone(),
            proto: self.proto,
            target_host: self.target_host.clone(),
            target_port: self.target_port,
            proxy_protocol: self.proxy_protocol,
            udp_idle_secs: self.udp_idle_secs,
            max_conns: self.max_conns,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpsRouteRow {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub hostname: String,
    pub target_host: String,
    pub target_port: u16,
    pub allow_cidrs: Vec<IpNet>,
    pub preserve_host: bool,
    pub max_conns: u32,
    pub enabled: bool,
    pub created_at: i64,
}

impl HttpsRouteRow {
    pub fn to_wire_rule(&self) -> Rule {
        Rule {
            id: self.id.clone(),
            proto: Proto::Tcp,
            target_host: self.target_host.clone(),
            target_port: self.target_port,
            proxy_protocol: ProxyProtocol::Off,
            udp_idle_secs: DEFAULT_UDP_IDLE_SECS,
            max_conns: self.max_conns,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdminUserRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target_id: Option<String>,
    pub detail_json: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct AuditQuery {
    pub before: Option<i64>,
    pub search: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, serde::Serialize)]
pub struct AuditPage {
    pub entries: Vec<AuditRow>,
    pub next_before: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("store worker closed")]
    Closed,
    #[error("filesystem error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database schema version {0} is newer than this PortLink build supports")]
    UnsupportedSchema(i64),
}

// Limit queued work; callers asynchronously wait for capacity rather than growing the queue.
const DB_QUEUE_CAPACITY: usize = 256;

type DbJob = Box<dyn FnOnce(&mut Connection) + Send>;

pub(crate) struct ConfigSnapshot {
    pub clients: Vec<ClientRow>,
    pub forwards: Vec<ForwardRow>,
    pub routes: Vec<HttpsRouteRow>,
}

#[derive(Clone)]
pub struct Store {
    tx: mpsc::Sender<DbJob>,
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Arc<Self>, StoreError> {
        let db_path = prepare_db_path(db_path)?;
        let mut conn = Connection::open(&db_path)?;
        init_sqlite(&mut conn)?;
        Ok(Self::spawn_worker(conn))
    }

    /// Read all reconciliation inputs in one read-only SQLite transaction.
    /// No migrations, worker, seeding or state creation.
    pub(crate) fn config_snapshot(db_path: &Path) -> Result<ConfigSnapshot, StoreError> {
        let metadata = match std::fs::symlink_metadata(db_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ConfigSnapshot {
                    clients: vec![],
                    forwards: vec![],
                    routes: vec![],
                });
            }
            Err(source) => {
                return Err(StoreError::Io {
                    path: db_path.to_owned(),
                    source,
                });
            }
        };
        if !metadata.is_file() {
            return Err(StoreError::Conflict(
                "database is not a regular file".into(),
            ));
        }
        for filename in ["portlink.db-wal", "portlink.db-shm", "portlink.db-journal"] {
            let path = db_path.with_file_name(filename);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if !meta.is_file() => {
                    return Err(StoreError::Conflict(
                        "database sidecar is not a regular file".into(),
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(StoreError::Io { path, source }),
            }
        }
        let mut conn =
            Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")?;
        let tx = conn.transaction()?;
        let version: i64 = tx.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })?;
        if version != LATEST_SCHEMA_VERSION {
            return Err(StoreError::Conflict(
                "config preview requires the current schema version".into(),
            ));
        }
        let clients = tx
            .prepare(
                "SELECT id, name, token_hash, enabled, created_at, last_seen_at, last_ip, version
                 FROM clients ORDER BY id",
            )?
            .query_map([], map_client_row)?
            .collect::<Result<Vec<_>, _>>()?;
        let forwards = tx
            .prepare(
                "SELECT id, client_id, name, proto, bind_addr, public_port,
                        target_host, target_port, proxy_protocol, allow_cidrs,
                        max_conns, udp_idle_secs, unbind_when_offline, enabled, created_at
                 FROM forwards ORDER BY id",
            )?
            .query_map([], map_forward_row)?
            .collect::<Result<Vec<_>, _>>()?;
        let routes = tx
            .prepare(
                "SELECT id, client_id, name, hostname, target_host, target_port,
                        allow_cidrs, preserve_host, max_conns, enabled, created_at
                 FROM https_routes ORDER BY id",
            )?
            .query_map([], map_https_route_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ConfigSnapshot {
            clients,
            forwards,
            routes,
        })
    }

    pub fn open_in_memory() -> Result<Arc<Self>, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        init_sqlite(&mut conn)?;
        Ok(Self::spawn_worker(conn))
    }

    fn spawn_worker(mut conn: Connection) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel::<DbJob>(DB_QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("portlink-sqlite".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    job(&mut conn);
                }
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            })
            .expect("spawn sqlite worker thread");
        Arc::new(Self { tx })
    }

    async fn exec<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let job: DbJob = Box::new(move |conn| {
            let res = f(conn);
            let _ = reply_tx.send(res);
        });
        self.tx.send(job).await.map_err(|_| StoreError::Closed)?;
        reply_rx.await.map_err(|_| StoreError::Closed)?
    }

    pub async fn seed_static_config(
        &self,
        clients: &[StaticClientConfig],
        forwards: &[StaticForwardConfig],
        default_max_conns: u32,
    ) -> Result<(), StoreError> {
        let clients = clients.to_vec();
        let forwards = forwards.to_vec();
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let now = unix_timestamp_secs();
            for c in &clients {
                let token_hash = hash_token(c.token.expose());
                tx.execute(
                    "INSERT INTO clients (id, name, token_hash, enabled, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        token_hash = excluded.token_hash,
                        enabled = excluded.enabled",
                    params![
                        c.id,
                        c.name,
                        token_hash.as_slice(),
                        i32::from(c.enabled),
                        now
                    ],
                )?;
            }
            for f in &forwards {
                let cidrs = serde_json::to_string(&f.allow_cidrs).unwrap_or_else(|_| "[]".into());
                let max_conns = f.max_conns.unwrap_or(default_max_conns);
                let udp_idle = f.udp_idle_secs.unwrap_or(DEFAULT_UDP_IDLE_SECS);
                tx.execute(
                    "INSERT INTO forwards (
                        id, client_id, name, proto, bind_addr, public_port,
                        target_host, target_port, proxy_protocol, allow_cidrs,
                        max_conns, udp_idle_secs, unbind_when_offline, enabled, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                    ON CONFLICT(id) DO NOTHING",
                    params![
                        f.id,
                        f.client_id,
                        if f.name.is_empty() { &f.id } else { &f.name },
                        f.proto.as_str(),
                        f.bind_addr.to_string(),
                        i64::from(f.public_port),
                        f.target_host,
                        i64::from(f.target_port),
                        f.proxy_protocol.as_str(),
                        cidrs,
                        i64::from(max_conns),
                        i64::from(udp_idle),
                        i32::from(f.unbind_when_offline),
                        i32::from(f.enabled),
                        now,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    // ------------------------------------------------------------------------
    // Clients
    // ------------------------------------------------------------------------

    pub async fn list_clients(&self) -> Result<Vec<ClientRow>, StoreError> {
        self.exec(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, token_hash, enabled, created_at, last_seen_at, last_ip, version
                 FROM clients ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map([], map_client_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_client(&self, id: &str) -> Result<Option<ClientRow>, StoreError> {
        let id = id.to_owned();
        self.exec(move |conn| {
            conn.query_row(
                "SELECT id, name, token_hash, enabled, created_at, last_seen_at, last_ip, version
                 FROM clients WHERE id = ?1",
                params![id],
                map_client_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_client(
        &self,
        name: String,
        actor: String,
    ) -> Result<(ClientRow, String), StoreError> {
        self.exec(move |conn| {
            let name = name.trim().to_owned();
            if name.is_empty() {
                return Err(StoreError::Conflict("client name cannot be empty".into()));
            }
            // ULID string uses Crockford Base32 [0-9A-Z], strictly alphanumeric with no '_'.
            let id = ulid::Ulid::new().to_string();
            let raw_token =
                generate_client_token(&id).map_err(|e| StoreError::Conflict(e.to_string()))?;
            let token_hash = hash_token(&raw_token);
            let now = unix_timestamp_secs();

            let tx = conn.transaction()?;
            let res = tx.execute(
                "INSERT INTO clients (id, name, token_hash, enabled, created_at)
                 VALUES (?1, ?2, ?3, 1, ?4)",
                params![id, name, token_hash.as_slice(), now],
            );
            map_client_name_conflict(res, &name)?;

            append_audit_tx(
                &tx,
                &actor,
                "client.create",
                Some(&id),
                &serde_json::json!({ "name": name }).to_string(),
            )?;
            tx.commit()?;

            Ok((
                ClientRow {
                    id,
                    name,
                    token_hash,
                    enabled: true,
                    created_at: now,
                    last_seen_at: None,
                    last_ip: None,
                    version: None,
                },
                raw_token,
            ))
        })
        .await
    }

    pub async fn update_client(
        &self,
        id: String,
        name: Option<String>,
        enabled: Option<bool>,
        actor: String,
    ) -> Result<ClientRow, StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let mut row = tx
                .query_row(
                    "SELECT id, name, token_hash, enabled, created_at, last_seen_at, last_ip, version
                     FROM clients WHERE id = ?1",
                    params![id],
                    map_client_row,
                )
                .optional()?
                .ok_or_else(|| StoreError::NotFound(format!("client '{id}'")))?;

            if let Some(new_name) = name {
                let trimmed = new_name.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(StoreError::Conflict("client name cannot be empty".into()));
                }
                row.name = trimmed;
            }
            if let Some(en) = enabled {
                row.enabled = en;
            }

            let res = tx.execute(
                "UPDATE clients SET name = ?1, enabled = ?2 WHERE id = ?3",
                params![row.name, i32::from(row.enabled), row.id],
            );
            map_client_name_conflict(res, &row.name)?;

            append_audit_tx(
                &tx,
                &actor,
                "client.update",
                Some(&row.id),
                &serde_json::json!({ "name": row.name, "enabled": row.enabled }).to_string(),
            )?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn rotate_client_token(
        &self,
        id: String,
        actor: String,
    ) -> Result<(ClientRow, String), StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let mut row = tx
                .query_row(
                    "SELECT id, name, token_hash, enabled, created_at, last_seen_at, last_ip, version
                     FROM clients WHERE id = ?1",
                    params![id],
                    map_client_row,
                )
                .optional()?
                .ok_or_else(|| StoreError::NotFound(format!("client '{id}'")))?;

            let raw_token = generate_client_token(&row.id)
                .map_err(|e| StoreError::Conflict(e.to_string()))?;
            let token_hash = hash_token(&raw_token);
            row.token_hash = token_hash;

            tx.execute(
                "UPDATE clients SET token_hash = ?1 WHERE id = ?2",
                params![token_hash.as_slice(), row.id],
            )?;
            append_audit_tx(&tx, &actor, "client.rotate_token", Some(&row.id), "{}")?;
            tx.commit()?;
            Ok((row, raw_token))
        })
        .await
    }

    pub async fn delete_client(&self, id: String, actor: String) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let changed = tx.execute("DELETE FROM clients WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("client '{id}'")));
            }
            append_audit_tx(&tx, &actor, "client.delete", Some(&id), "{}")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn update_client_presence(
        &self,
        id: String,
        last_seen_at: i64,
        last_ip: Option<String>,
        version: Option<String>,
    ) -> Result<(), StoreError> {
        self.exec(move |conn| {
            conn.execute(
                "UPDATE clients
                 SET last_seen_at = ?1,
                     last_ip = COALESCE(?2, last_ip),
                     version = COALESCE(?3, version)
                 WHERE id = ?4",
                params![last_seen_at, last_ip, version, id],
            )?;
            Ok(())
        })
        .await
    }

    // ------------------------------------------------------------------------
    // Forwards
    // ------------------------------------------------------------------------

    pub async fn list_forwards(&self) -> Result<Vec<ForwardRow>, StoreError> {
        self.exec(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, client_id, name, proto, bind_addr, public_port,
                        target_host, target_port, proxy_protocol, allow_cidrs,
                        max_conns, udp_idle_secs, unbind_when_offline, enabled, created_at
                 FROM forwards ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map([], map_forward_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_forward(&self, id: &str) -> Result<Option<ForwardRow>, StoreError> {
        let id = id.to_owned();
        self.exec(move |conn| {
            conn.query_row(
                "SELECT id, client_id, name, proto, bind_addr, public_port,
                        target_host, target_port, proxy_protocol, allow_cidrs,
                        max_conns, udp_idle_secs, unbind_when_offline, enabled, created_at
                 FROM forwards WHERE id = ?1",
                params![id],
                map_forward_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn insert_forward(
        &self,
        row: ForwardRow,
        actor: String,
    ) -> Result<ForwardRow, StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let cidrs = serde_json::to_string(&row.allow_cidrs).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO forwards (
                    id, client_id, name, proto, bind_addr, public_port,
                    target_host, target_port, proxy_protocol, allow_cidrs,
                    max_conns, udp_idle_secs, unbind_when_offline, enabled, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    row.id,
                    row.client_id,
                    row.name,
                    row.proto.as_str(),
                    row.bind_addr.to_string(),
                    i64::from(row.public_port),
                    row.target_host,
                    i64::from(row.target_port),
                    row.proxy_protocol.as_str(),
                    cidrs,
                    i64::from(row.max_conns),
                    i64::from(row.udp_idle_secs),
                    i32::from(row.unbind_when_offline),
                    i32::from(row.enabled),
                    row.created_at,
                ],
            )?;
            append_audit_tx(
                &tx,
                &actor,
                "forward.create",
                Some(&row.id),
                &serde_json::json!({
                    "name": row.name,
                    "client_id": row.client_id,
                    "proto": row.proto.as_str(),
                    "bind_addr": row.bind_addr.to_string(),
                    "public_port": row.public_port,
                    "target": format!("{}:{}", row.target_host, row.target_port),
                })
                .to_string(),
            )?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn update_forward(
        &self,
        row: ForwardRow,
        actor: String,
    ) -> Result<ForwardRow, StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let cidrs = serde_json::to_string(&row.allow_cidrs).unwrap_or_else(|_| "[]".into());
            let changed = tx.execute(
                "UPDATE forwards SET
                    client_id = ?1, name = ?2, proto = ?3, bind_addr = ?4, public_port = ?5,
                    target_host = ?6, target_port = ?7, proxy_protocol = ?8, allow_cidrs = ?9,
                    max_conns = ?10, udp_idle_secs = ?11, unbind_when_offline = ?12, enabled = ?13
                 WHERE id = ?14",
                params![
                    row.client_id,
                    row.name,
                    row.proto.as_str(),
                    row.bind_addr.to_string(),
                    i64::from(row.public_port),
                    row.target_host,
                    i64::from(row.target_port),
                    row.proxy_protocol.as_str(),
                    cidrs,
                    i64::from(row.max_conns),
                    i64::from(row.udp_idle_secs),
                    i32::from(row.unbind_when_offline),
                    i32::from(row.enabled),
                    row.id,
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("forward '{}'", row.id)));
            }
            append_audit_tx(
                &tx,
                &actor,
                "forward.update",
                Some(&row.id),
                &serde_json::json!({
                    "name": row.name,
                    "proto": row.proto.as_str(),
                    "public_port": row.public_port,
                    "target": format!("{}:{}", row.target_host, row.target_port),
                    "enabled": row.enabled,
                })
                .to_string(),
            )?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn delete_forward(&self, id: String, actor: String) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let changed = tx.execute("DELETE FROM forwards WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("forward '{id}'")));
            }
            append_audit_tx(&tx, &actor, "forward.delete", Some(&id), "{}")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    // ------------------------------------------------------------------------
    // HTTPS Reverse Proxy Routes
    // ------------------------------------------------------------------------

    pub async fn seed_static_https_routes(
        &self,
        routes: &[StaticHttpsRouteConfig],
        default_max_conns: u32,
    ) -> Result<(), StoreError> {
        let routes = routes.to_vec();
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let now = unix_timestamp_secs();
            for r in &routes {
                let hostname =
                    normalize_and_validate_hostname(&r.hostname).map_err(StoreError::Conflict)?;
                let cidrs = serde_json::to_string(&r.allow_cidrs).unwrap_or_else(|_| "[]".into());
                let max_conns = r.max_conns.unwrap_or(default_max_conns).max(1);
                tx.execute(
                    "INSERT INTO https_routes (
                        id, client_id, name, hostname, target_host, target_port,
                        allow_cidrs, preserve_host, max_conns, enabled, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                    ON CONFLICT(id) DO NOTHING",
                    params![
                        r.id,
                        r.client_id,
                        if r.name.is_empty() { &r.id } else { &r.name },
                        hostname,
                        r.target_host,
                        i64::from(r.target_port),
                        cidrs,
                        i32::from(r.preserve_host),
                        i64::from(max_conns),
                        i32::from(r.enabled),
                        now,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_https_routes(&self) -> Result<Vec<HttpsRouteRow>, StoreError> {
        self.exec(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, client_id, name, hostname, target_host, target_port,
                        allow_cidrs, preserve_host, max_conns, enabled, created_at
                 FROM https_routes ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map([], map_https_route_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_https_route(&self, id: &str) -> Result<Option<HttpsRouteRow>, StoreError> {
        let id = id.to_owned();
        self.exec(move |conn| {
            conn.query_row(
                "SELECT id, client_id, name, hostname, target_host, target_port,
                        allow_cidrs, preserve_host, max_conns, enabled, created_at
                 FROM https_routes WHERE id = ?1",
                params![id],
                map_https_route_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn insert_https_route(
        &self,
        row: HttpsRouteRow,
        actor: String,
    ) -> Result<HttpsRouteRow, StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let cidrs = serde_json::to_string(&row.allow_cidrs).unwrap_or_else(|_| "[]".into());
            let res = tx.execute(
                "INSERT INTO https_routes (
                    id, client_id, name, hostname, target_host, target_port,
                    allow_cidrs, preserve_host, max_conns, enabled, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.id,
                    row.client_id,
                    row.name,
                    row.hostname,
                    row.target_host,
                    i64::from(row.target_port),
                    cidrs,
                    i32::from(row.preserve_host),
                    i64::from(row.max_conns),
                    i32::from(row.enabled),
                    row.created_at,
                ],
            );
            map_unique_conflict(res, "hostname", &row.hostname)?;
            append_audit_tx(
                &tx,
                &actor,
                "https_route.create",
                Some(&row.id),
                &serde_json::json!({
                    "name": row.name,
                    "client_id": row.client_id,
                    "hostname": row.hostname,
                    "target": format!("{}:{}", row.target_host, row.target_port),
                })
                .to_string(),
            )?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn update_https_route(
        &self,
        row: HttpsRouteRow,
        actor: String,
    ) -> Result<HttpsRouteRow, StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let cidrs = serde_json::to_string(&row.allow_cidrs).unwrap_or_else(|_| "[]".into());
            let res = tx.execute(
                "UPDATE https_routes SET
                    client_id = ?1, name = ?2, hostname = ?3, target_host = ?4, target_port = ?5,
                    allow_cidrs = ?6, preserve_host = ?7, max_conns = ?8, enabled = ?9
                 WHERE id = ?10",
                params![
                    row.client_id,
                    row.name,
                    row.hostname,
                    row.target_host,
                    i64::from(row.target_port),
                    cidrs,
                    i32::from(row.preserve_host),
                    i64::from(row.max_conns),
                    i32::from(row.enabled),
                    row.id,
                ],
            );
            let changed = map_unique_conflict(res, "hostname", &row.hostname)?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("https route '{}'", row.id)));
            }
            append_audit_tx(
                &tx,
                &actor,
                "https_route.update",
                Some(&row.id),
                &serde_json::json!({
                    "name": row.name,
                    "hostname": row.hostname,
                    "target": format!("{}:{}", row.target_host, row.target_port),
                    "enabled": row.enabled,
                })
                .to_string(),
            )?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn delete_https_route(&self, id: String, actor: String) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let changed = tx.execute("DELETE FROM https_routes WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("https route '{id}'")));
            }
            append_audit_tx(&tx, &actor, "https_route.delete", Some(&id), "{}")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    // ------------------------------------------------------------------------
    // Admin & audit & settings
    // ------------------------------------------------------------------------

    pub async fn admin_exists(&self) -> Result<bool, StoreError> {
        self.exec(|conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
            Ok(count > 0)
        })
        .await
    }

    pub async fn create_admin_user(
        &self,
        username: String,
        password_hash: String,
    ) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let now = unix_timestamp_secs();
            conn.execute(
                "INSERT INTO admin_users (username, password_hash, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
                params![username, password_hash, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_admin_user(&self, username: &str) -> Result<Option<AdminUserRow>, StoreError> {
        let username = username.to_owned();
        self.exec(move |conn| {
            conn.query_row(
                "SELECT id, username, password_hash, created_at FROM admin_users WHERE username = ?1",
                params![username],
                |r| {
                    Ok(AdminUserRow {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_admin_password(
        &self,
        username: String,
        password_hash: String,
        actor: String,
    ) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let changed = tx.execute(
                "UPDATE admin_users SET password_hash = ?1 WHERE username = ?2",
                params![password_hash, username],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound(format!("admin user '{username}'")));
            }
            append_audit_tx(&tx, &actor, "admin.password_change", Some(&username), "{}")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_audit(&self, limit: usize) -> Result<Vec<AuditRow>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        self.exec(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, ts, actor, action, target_id, detail_json
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], |r| {
                    Ok(AuditRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        actor: r.get(2)?,
                        action: r.get(3)?,
                        target_id: r.get(4)?,
                        detail_json: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    /// Scan at most 5,000 audit rows per request, returning at most 200.
    /// A sparse search can return an empty page with a continuation cursor.
    pub async fn audit_page(&self, query: AuditQuery) -> Result<AuditPage, StoreError> {
        let limit = query.limit.unwrap_or(100).clamp(1, 200);
        let search = query.search.unwrap_or_default().trim().to_owned();
        if search.len() > 256 || query.before.is_some_and(|id| id <= 0) {
            return Err(StoreError::Conflict(
                "invalid audit search or cursor".into(),
            ));
        }
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let before = query.before;
            let (count, floor): (i64, Option<i64>) = tx.query_row(
                "SELECT COUNT(*), MIN(id) FROM (
                    SELECT id FROM audit_log
                    WHERE id <= COALESCE(?1 - 1, 9223372036854775807)
                    ORDER BY id DESC LIMIT 5000
                 )",
                [before],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let Some(floor) = floor else {
                return Ok(AuditPage {
                    entries: vec![],
                    next_before: None,
                });
            };
            let mut stmt = tx.prepare(
                "SELECT id, ts, actor, action, target_id, detail_json
                 FROM audit_log
                 WHERE id >= ?1 AND id <= COALESCE(?2 - 1, 9223372036854775807)
                 AND (?3 = '' OR instr(lower(actor), lower(?3)) > 0
                      OR instr(lower(action), lower(?3)) > 0
                      OR instr(lower(COALESCE(target_id, '')), lower(?3)) > 0
                      OR instr(lower(detail_json), lower(?3)) > 0)
                 ORDER BY id DESC LIMIT ?4",
            )?;
            let mut entries = stmt
                .query_map(params![floor, before, search, (limit + 1) as i64], |r| {
                    Ok(AuditRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        actor: r.get(2)?,
                        action: r.get(3)?,
                        target_id: r.get(4)?,
                        detail_json: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let next_before = if entries.len() > limit {
                entries.truncate(limit);
                entries.last().map(|row| row.id)
            } else if count == 5000 {
                Some(floor)
            } else {
                None
            };
            Ok(AuditPage {
                entries,
                next_before,
            })
        })
        .await
    }

    /// Explicit operator retention, limited to 1,000 old rows per invocation.
    /// Record the prune in the same transaction so the action remains auditable.
    pub async fn prune_audit(&self, keep_days: u32, actor: String) -> Result<usize, StoreError> {
        if !(1..=36500).contains(&keep_days) {
            return Err(StoreError::Conflict("keep_days must be 1..=36500".into()));
        }
        self.exec(move |conn| {
            let tx = conn.transaction()?;
            let cutoff = unix_timestamp_secs() - i64::from(keep_days) * 86400;
            let deleted = tx.execute(
                "DELETE FROM audit_log WHERE id IN (
                    SELECT id FROM audit_log WHERE ts < ?1 ORDER BY ts, id LIMIT 1000
                )",
                [cutoff],
            )?;
            if deleted > 0 {
                append_audit_tx(
                    &tx,
                    &actor,
                    "audit.prune",
                    None,
                    &serde_json::json!({ "deleted": deleted, "cutoff": cutoff }).to_string(),
                )?;
            }
            tx.commit()?;
            Ok(deleted)
        })
        .await
    }

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let key = key.to_owned();
        self.exec(move |conn| {
            conn.query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_setting(
        &self,
        key: String,
        value_json: String,
        actor: String,
    ) -> Result<(), StoreError> {
        self.exec(move |conn| {
            let now = unix_timestamp_secs();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO settings (key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![key, value_json, now],
            )?;
            append_audit_tx(
                &tx,
                &actor,
                "settings.update",
                Some(&key),
                &value_json,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn checkpoint_wal(&self) -> Result<(), StoreError> {
        self.exec(|conn| {
            conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
            Ok(())
        })
        .await
    }
}

/// Create private state by default, but do not silently chmod existing installations.
fn prepare_db_path(db_path: &Path) -> Result<PathBuf, StoreError> {
    let io_err = |path: &Path, source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(parent).map_err(|e| io_err(parent, e))?;
    let parent = parent.canonicalize().map_err(|e| io_err(parent, e))?;
    let name = db_path.file_name().ok_or_else(|| {
        io_err(
            db_path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "expected database file"),
        )
    })?;
    let db_path = parent.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&db_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err(&db_path, e)),
    }
    let metadata = std::fs::symlink_metadata(&db_path).map_err(|e| io_err(&db_path, e))?;
    if !metadata.file_type().is_file() {
        return Err(io_err(
            &db_path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "database must be a regular file, not a symlink",
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            tracing::warn!(
                "existing database is accessible to other users; restrict its permissions"
            );
        }
        let dir = parent.metadata().map_err(|e| io_err(&parent, e))?;
        if dir.permissions().mode() & 0o022 != 0 {
            tracing::warn!(
                "database directory is writable by other users; restrict its permissions"
            );
        }
    }
    Ok(db_path)
}

pub(crate) const LATEST_SCHEMA_VERSION: i64 = 2;

fn init_sqlite(conn: &mut Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    apply_migration(conn, 1, include_str!("../../migrations/0001_init.sql"))?;
    apply_migration(
        conn,
        2,
        include_str!("../../migrations/0002_https_routes.sql"),
    )?;
    Ok(())
}

fn apply_migration(conn: &mut Connection, version: i64, sql: &str) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );",
    )?;
    let latest: Option<i64> =
        tx.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })?;
    if let Some(latest) = latest
        && latest > LATEST_SCHEMA_VERSION
    {
        return Err(StoreError::UnsupportedSchema(latest));
    }
    let applied: Option<i64> = tx
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = ?1",
            params![version],
            |r| r.get(0),
        )
        .optional()?;
    if applied.is_none() {
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![version, unix_timestamp_secs()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn append_audit_tx(
    tx: &rusqlite::Transaction<'_>,
    actor: &str,
    action: &str,
    target_id: Option<&str>,
    detail_json: &str,
) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT INTO audit_log (ts, actor, action, target_id, detail_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![unix_timestamp_secs(), actor, action, target_id, detail_json],
    )?;
    Ok(())
}

fn map_client_row(r: &rusqlite::Row<'_>) -> Result<ClientRow, rusqlite::Error> {
    let hash_vec: Vec<u8> = r.get(2)?;
    let token_hash: [u8; 32] = hash_vec.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "token_hash".into(), rusqlite::types::Type::Blob)
    })?;
    let enabled_i: i32 = r.get(3)?;
    Ok(ClientRow {
        id: r.get(0)?,
        name: r.get(1)?,
        token_hash,
        enabled: enabled_i != 0,
        created_at: r.get(4)?,
        last_seen_at: r.get(5)?,
        last_ip: r.get(6)?,
        version: r.get(7)?,
    })
}

fn invalid_row_value(index: usize, message: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        )),
    )
}

fn map_forward_row(r: &rusqlite::Row<'_>) -> Result<ForwardRow, rusqlite::Error> {
    let proto_s: String = r.get(3)?;
    let bind_s: String = r.get(4)?;
    let public_port: u16 = r.get(5)?;
    let target_port: u16 = r.get(7)?;
    let proxy_s: String = r.get(8)?;
    let cidrs_s: String = r.get(9)?;
    let max_conns: u32 = r.get(10)?;
    let udp_idle_secs: u32 = r.get(11)?;
    let unbind_i: i32 = r.get(12)?;
    let enabled_i: i32 = r.get(13)?;

    let proto = match proto_s.as_str() {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "both" => Proto::Both,
        _ => return Err(invalid_row_value(3, "invalid forwarding protocol")),
    };
    let bind_addr: IpAddr = bind_s
        .parse()
        .map_err(|_| invalid_row_value(4, "invalid forwarding bind address"))?;
    let proxy_protocol = match proxy_s.as_str() {
        "off" => ProxyProtocol::Off,
        "v1" => ProxyProtocol::V1,
        "v2" => ProxyProtocol::V2,
        _ => return Err(invalid_row_value(8, "invalid proxy protocol")),
    };
    let allow_cidrs: Vec<IpNet> = serde_json::from_str(&cidrs_s)
        .map_err(|_| invalid_row_value(9, "invalid forwarding CIDR allowlist"))?;

    Ok(ForwardRow {
        id: r.get(0)?,
        client_id: r.get(1)?,
        name: r.get(2)?,
        proto,
        bind_addr,
        public_port,
        target_host: r.get(6)?,
        target_port,
        proxy_protocol,
        allow_cidrs,
        max_conns,
        udp_idle_secs,
        unbind_when_offline: unbind_i != 0,
        enabled: enabled_i != 0,
        created_at: r.get(14)?,
    })
}

fn map_https_route_row(r: &rusqlite::Row<'_>) -> Result<HttpsRouteRow, rusqlite::Error> {
    let target_port: u16 = r.get(5)?;
    let cidrs_s: String = r.get(6)?;
    let preserve_i: i32 = r.get(7)?;
    let max_conns: u32 = r.get(8)?;
    let enabled_i: i32 = r.get(9)?;
    let allow_cidrs: Vec<IpNet> = serde_json::from_str(&cidrs_s)
        .map_err(|_| invalid_row_value(6, "invalid HTTPS CIDR allowlist"))?;

    Ok(HttpsRouteRow {
        id: r.get(0)?,
        client_id: r.get(1)?,
        name: r.get(2)?,
        hostname: r.get(3)?,
        target_host: r.get(4)?,
        target_port,
        allow_cidrs,
        preserve_host: preserve_i != 0,
        max_conns,
        enabled: enabled_i != 0,
        created_at: r.get(10)?,
    })
}

fn map_unique_conflict(
    res: Result<usize, rusqlite::Error>,
    label: &str,
    value: &str,
) -> Result<usize, StoreError> {
    if let Err(rusqlite::Error::SqliteFailure(err, _)) = &res
        && err.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return Err(StoreError::Conflict(format!(
            "{label} '{value}' already exists"
        )));
    }
    Ok(res?)
}

fn map_client_name_conflict(
    res: Result<usize, rusqlite::Error>,
    name: &str,
) -> Result<(), StoreError> {
    map_unique_conflict(res, "client name", name)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_client_token;

    #[tokio::test]
    async fn database_queue_waits_for_capacity_without_growing() {
        let store = Store::open_in_memory().unwrap();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        store
            .tx
            .send(Box::new(move |_| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            }))
            .await
            .unwrap_or_else(|_| panic!("worker closed"));
        entered_rx.await.unwrap();
        for _ in 0..DB_QUEUE_CAPACITY {
            assert!(store.tx.try_send(Box::new(|_| {})).is_ok());
        }
        let mut pending = Box::pin(store.exec(|_| Ok(42)));
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert_eq!(store.tx.capacity(), 0);
        release_tx.send(()).unwrap();
        assert_eq!(pending.await.unwrap(), 42);
    }

    #[test]
    fn migrations_skip_applied_sql_and_roll_back_on_error() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migration(&mut conn, 1, "CREATE TABLE once_only (id INTEGER)").unwrap();
        apply_migration(&mut conn, 1, "CREATE TABLE once_only (id INTEGER)").unwrap();
        assert!(
            apply_migration(
                &mut conn,
                2,
                "CREATE TABLE partial_table (id INTEGER); INVALID SQL",
            )
            .is_err()
        );
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'partial_table'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        conn.execute(
            "INSERT INTO schema_migrations VALUES (?1, 0)",
            [LATEST_SCHEMA_VERSION + 1],
        )
        .unwrap();
        assert!(matches!(
            apply_migration(&mut conn, 1, "SELECT 1"),
            Err(StoreError::UnsupportedSchema(_))
        ));
    }

    #[test]
    fn database_path_creation_reports_errors() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("not_a_directory");
        std::fs::write(&file, "").unwrap();
        assert!(matches!(
            Store::open(&file.join("db.sqlite")),
            Err(StoreError::Io { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn new_database_is_private_and_symlinks_are_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("private");
        let path = dir.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        let link = temp.path().join("symlink");
        symlink(&path, &link).unwrap();
        assert!(matches!(Store::open(&link), Err(StoreError::Io { .. })));
        drop(store);
    }

    #[tokio::test]
    async fn malformed_saved_rules_are_rejected_and_cached_rules_retained() {
        use crate::server::control::SessionRegistry;
        use crate::server::stats::ServerStats;
        use crate::server::{build_rules_by_client, sync_all_client_rules};

        let store = Store::open_in_memory().unwrap();
        let (client, _) = store
            .create_client("client".into(), "admin".into())
            .await
            .unwrap();
        let original = ForwardRow {
            id: "test_rule".into(),
            client_id: client.id.clone(),
            name: "test".into(),
            proto: Proto::Tcp,
            bind_addr: "127.0.0.1".parse().unwrap(),
            public_port: 8080,
            target_host: "127.0.0.1".into(),
            target_port: 80,
            proxy_protocol: ProxyProtocol::Off,
            allow_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            max_conns: 1024,
            udp_idle_secs: 60,
            unbind_when_offline: false,
            enabled: true,
            created_at: unix_timestamp_secs(),
        };
        store
            .insert_forward(original, "admin".into())
            .await
            .unwrap();
        let rows = store.list_forwards().await.unwrap();
        let registry = SessionRegistry::with_records(
            vec![],
            build_rules_by_client(&rows, &[]).into_iter().collect(),
            Arc::new(ServerStats::default()),
            1,
            1,
            None,
        );
        for query in [
            "UPDATE forwards SET allow_cidrs = 'broken'",
            "UPDATE forwards SET allow_cidrs = '[]', bind_addr = 'broken'",
            "UPDATE forwards SET bind_addr = '127.0.0.1', proto = 'broken'",
            "UPDATE forwards SET proto = 'tcp', proxy_protocol = 'broken'",
        ] {
            store
                .exec(move |conn| {
                    conn.execute_batch("PRAGMA ignore_check_constraints = ON")?;
                    conn.execute(query, [])?;
                    Ok(())
                })
                .await
                .unwrap();
            assert!(store.list_forwards().await.is_err());
            sync_all_client_rules(&registry, &store).await;
            assert_eq!(registry.rules_by_client.get(&client.id).unwrap().len(), 1);
        }
        store
            .exec(|conn| {
                conn.execute("DELETE FROM forwards", [])?;
                Ok(())
            })
            .await
            .unwrap();
        sync_all_client_rules(&registry, &store).await;
        assert!(registry.rules_by_client.get(&client.id).unwrap().is_empty());
    }

    #[tokio::test]
    async fn audit_cursor_bounds_search_and_prune_records_action() {
        let store = Store::open_in_memory().unwrap();
        store
            .exec(|conn| {
                let tx = conn.transaction()?;
                for id in 1..=5010 {
                    let actor = if id == 1 { "match%" } else { "other" };
                    tx.execute(
                        "INSERT INTO audit_log (ts, actor, action, detail_json)
                         VALUES (0, ?1, 'fixture', '{}')",
                        [actor],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
        let first = store
            .audit_page(AuditQuery {
                search: Some("match%".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(first.entries.is_empty());
        assert_eq!(first.next_before, Some(11));
        let next = store
            .audit_page(AuditQuery {
                search: Some("match%".into()),
                before: first.next_before,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(next.entries.len(), 1);
        assert_eq!(next.entries[0].id, 1);
        assert!(next.next_before.is_none());
        let latest = store
            .audit_page(AuditQuery {
                limit: Some(2),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(latest.entries.len(), 2);
        let cursor = latest.next_before.unwrap();
        store
            .create_client("new client".into(), "admin".into())
            .await
            .unwrap();
        let page = store
            .audit_page(AuditQuery {
                before: Some(cursor),
                limit: Some(2),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(page.entries.iter().all(|row| row.id < cursor));
        assert_eq!(store.prune_audit(90, "admin".into()).await.unwrap(), 1000);
        let rows = store.list_audit(1).await.unwrap();
        assert_eq!(rows[0].action, "audit.prune");
        assert_eq!(rows[0].actor, "admin");
    }

    #[tokio::test]
    async fn sqlite_store_client_forward_and_audit_lifecycle() {
        let store = Store::open_in_memory().unwrap();
        let (c, raw_tok) = store
            .create_client("home-box".into(), "admin".into())
            .await
            .unwrap();
        assert_eq!(parse_client_token(&raw_tok).unwrap().client_id, c.id);

        let fwd = ForwardRow {
            id: ulid::Ulid::new().to_string(),
            client_id: c.id.clone(),
            name: "http".into(),
            proto: Proto::Tcp,
            bind_addr: "0.0.0.0".parse().unwrap(),
            public_port: 8080,
            target_host: "127.0.0.1".into(),
            target_port: 80,
            proxy_protocol: ProxyProtocol::Off,
            allow_cidrs: vec![],
            max_conns: 1024,
            udp_idle_secs: 60,
            unbind_when_offline: false,
            enabled: true,
            created_at: unix_timestamp_secs(),
        };
        store
            .insert_forward(fwd.clone(), "admin".into())
            .await
            .unwrap();
        assert_eq!(store.list_forwards().await.unwrap().len(), 1);

        let route = HttpsRouteRow {
            id: format!("https_{}", ulid::Ulid::new()),
            client_id: c.id.clone(),
            name: "app".into(),
            hostname: "app.example.com".into(),
            target_host: "127.0.0.1".into(),
            target_port: 3000,
            allow_cidrs: vec![],
            preserve_host: true,
            max_conns: 512,
            enabled: true,
            created_at: unix_timestamp_secs(),
        };
        store
            .insert_https_route(route.clone(), "admin".into())
            .await
            .unwrap();
        assert_eq!(store.list_https_routes().await.unwrap().len(), 1);
        assert!(
            store
                .insert_https_route(
                    HttpsRouteRow {
                        id: format!("https_{}", ulid::Ulid::new()),
                        ..route
                    },
                    "admin".into()
                )
                .await
                .is_err()
        );

        let audit = store.list_audit(10).await.unwrap();
        assert_eq!(audit.len(), 3);
        assert_eq!(audit[0].action, "https_route.create");
        assert_eq!(audit[1].action, "forward.create");
        assert_eq!(audit[2].action, "client.create");

        store.delete_client(c.id, "admin".into()).await.unwrap();
        assert!(store.list_forwards().await.unwrap().is_empty());
        assert!(store.list_https_routes().await.unwrap().is_empty());
    }
}
