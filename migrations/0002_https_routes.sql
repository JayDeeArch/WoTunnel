CREATE TABLE IF NOT EXISTS https_routes (
    id            TEXT PRIMARY KEY,
    client_id     TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    hostname      TEXT NOT NULL UNIQUE,
    target_host   TEXT NOT NULL,
    target_port   INTEGER NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    allow_cidrs   TEXT NOT NULL DEFAULT '[]',
    preserve_host INTEGER NOT NULL DEFAULT 1,
    max_conns     INTEGER NOT NULL DEFAULT 1024,
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_https_routes_client_id ON https_routes(client_id);
