CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    token_hash   BLOB NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER,
    last_ip      TEXT,
    version      TEXT
);

CREATE TABLE IF NOT EXISTS forwards (
    id                  TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    proto               TEXT NOT NULL CHECK (proto IN ('tcp', 'udp', 'both')),
    bind_addr           TEXT NOT NULL,
    public_port         INTEGER NOT NULL CHECK (public_port BETWEEN 1 AND 65535),
    target_host         TEXT NOT NULL,
    target_port         INTEGER NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    proxy_protocol      TEXT NOT NULL DEFAULT 'off' CHECK (proxy_protocol IN ('off', 'v1', 'v2')),
    allow_cidrs         TEXT NOT NULL DEFAULT '[]',
    max_conns           INTEGER NOT NULL DEFAULT 2048,
    udp_idle_secs       INTEGER NOT NULL DEFAULT 60,
    unbind_when_offline INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_forwards_client_id ON forwards(client_id);

CREATE TABLE IF NOT EXISTS admin_users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_id   TEXT,
    detail_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_hourly (
    hour_ts   INTEGER NOT NULL,
    rule_id   TEXT NOT NULL REFERENCES forwards(id) ON DELETE CASCADE,
    rx_bytes  INTEGER NOT NULL DEFAULT 0,
    tx_bytes  INTEGER NOT NULL DEFAULT 0,
    conns     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, rule_id)
);
