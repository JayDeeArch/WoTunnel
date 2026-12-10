# PortLink: Project Plan

> Working title. A lightweight, multithreaded Rust reverse port forwarder (TCP + UDP) with two run modes: **server** (public endpoint on a VPS) and **client** (connector behind NAT/firewall). One binary, one web UI for managing forwards.

---

## 1. Summary

- `portlink server` runs on the VPS. It exposes public ports, hosts a small web UI/API, and accepts control/tunnel connections from clients.
- `portlink client` runs on any machine (home, office, another VPS). It dials **out** to the server, so no inbound firewall or NAT rules are needed on the client side.
- In the web UI or API you create a rule such as `public :8080 → client "home" → 127.0.0.1:80` or `public :8080 → client "home" → 192.168.1.50:80`. The server validates, binds the port, and pushes the rule to the client live with no restart.
- The server only forwards. It sees `rule_id` and a target string (`target_host`, `target_port`). The **client** resolves and dials the target, which is why LAN targets work.

### Non-goals (v1)

- No HTTP/HTTPS host-based routing or TLS termination (possible later in Phase 6).
- No VPN or L3 tunnelling, and no ICMP.
- No clustering or multi-server HA.
- No peer-to-peer or hole-punching.
- No protocols that embed IP literals or dynamically negotiate secondary ports (e.g., active FTP, SIP ALG).

---

## 2. Architecture

```
                     Internet users
                          │  tcp/udp :8080
                          ▼
┌──────────────────────────────────────────────┐
│ VPS (public): portlink server                │
│                                              │
│  Public listeners (tcp/udp per rule)         │
│        │                                     │
│        ▼                                     │
│  ForwardManager ◄── Web UI / REST API ──► SQLite (WAL)
│        │              (127.0.0.1:7001)       │
│        ▼                                     │
│  Control listener  :7000  (TLS 1.3 + mux)    │
└────────▲─────────────────────────────────────┘
         │  client dials OUT (NAT-friendly)
┌────────┴─────────────────────────────────────┐
│ Client network: portlink client              │
│     ├──► 127.0.0.1:80        (the client box)│
│     └──► 192.168.1.50:80     (another LAN host)
└──────────────────────────────────────────────┘
```

### Connection model

1. Client opens **one** outbound TCP connection to `server:7000`, performs TLS 1.3, then runs a **stream multiplexer** (`yamux`) on top.
   - Because `yamux` uses `futures::io::{AsyncRead, AsyncWrite}`, wrap sockets via `tokio_util::compat::TokioAsyncReadCompatExt` inside the `transport` module so the rest of the codebase operates purely on Tokio `AsyncRead + AsyncWrite + Send + Unpin`.
2. Client opens stream #1 as the **control stream**: auth, initial rule sync, live rule updates, rule health feedback, heartbeats, and kick notices.
3. For every public TCP connection or new UDP flow, the **server opens a new data stream to the client**. The client reads the stream header, checks its ACL, dials the target, replies `OpenOk`/`OpenErr`, and pipes bytes.

Why this shape:

- Single firewall port on the VPS for all tunnels, no per-connection TLS handshakes, and no data-channel tokens to manage.
- TCP is terminated at both ends (we proxy *streams*, not IP packets), avoiding TCP-over-TCP congestion meltdown.
- A `Transport` trait (`dial` / `accept` → `MuxSession`) isolates framing and multiplexing so QUIC (`quinn`) can drop in later (Phase 5) without touching forwarding logic.

---

## 3. Key decisions

| Area | Decision | Why | Alternatives considered |
|---|---|---|---|
| Async runtime | `tokio` multi-thread (client configurable down to 1–2 workers) | Mature, work-stealing spreads per-connection tasks over cores for free | `smol`, `glommio` (io_uring, Linux-only) |
| Transport (MVP) | TLS 1.3 (`rustls`) + `yamux` over one TCP connection | Works through nearly any network/firewall; simple; one port | One TCP connection per forwarded connection (extra handshake latency) |
| Transport (later) | QUIC (`quinn`) with datagrams, TCP+TLS fallback | No head-of-line blocking, native UDP datagrams, connection migration | n/a |
| TLS crypto provider | `ring` (MVP) or `aws-lc-rs` | `ring` avoids CMake/NASM cross-compile friction for musl/Windows targets | `aws-lc-rs` (faster on some CPUs, heavier build toolchain) |
| Direction | Client dials out; server opens data streams toward the client | NAT/CGNAT friendly | Server dials client (needs inbound access) |
| Target resolution | Done by the client, connect-by-resolved-IP | Enables LAN targets and prevents DNS-rebinding TOCTOU | Server-side resolution (can't reach LANs) |
| UDP (MVP) | One mux stream per UDP flow, `[u16 len][payload]` frames | Simple lifecycle (stream close = flow end), works over any stream mux | Flow-ID table + shared stream |
| Wire format | `postcard` (serde) + length-delimited frames, explicit `proto_ver` | Tiny, fast, zero-alloc-friendly, no schema codegen | `bincode`, protobuf |
| Persistence | SQLite via `rusqlite` (`bundled`, WAL mode), server-only feature | Robust ACID transactions, migrations, audit-log queries | `redb` (pure Rust) or atomic JSON file |
| Web | `axum` + `askama` templates + `htmx` + SSE, assets embedded | No Node toolchain, tiny binary, REST JSON API shares handlers | SPA (Svelte/Preact) |
| Auth | High-entropy client token (SHA-256 hashed) + SPKI TLS pin; Argon2id for admin password | Fast constant-time token verify resists auth CPU DoS; no PKI required | Argon2 on client tokens (DoS risk), mTLS, Noise (`snow`) |
| Allocator | `mimalloc` | musl's default allocator scales poorly under multithreaded load | system allocator |
| Packaging | Single crate with features `default = ["server", "client"]` | Client-only build (`--no-default-features --features client`) skips axum/SQLite/argon2 and stays tiny with zero C deps | Workspace with separate binaries |

---

## 4. Wire protocol

### Framing

- **Control stream (stream #1, client-opened)**: `tokio_util::codec::LengthDelimitedCodec` with a **4-byte big-endian length prefix**, `postcard`-encoded messages:
  - **Pre-auth max frame**: `64 KiB` (bounds unauthenticated memory).
  - **Post-auth max frame**: `2 MiB` (accommodates large `SyncRules` snapshots).
- **Data streams (streams 2+, server-opened)**:
  - **Handshake phase**: `LengthDelimitedCodec` with a **2-byte big-endian length prefix** (max `4 KiB`) carries one `OpenTcp` / `OpenUdp` request and one `OpenOk` / `OpenErr` response.
  - **Handoff rule (critical)**: After reading the handshake message, call `Framed::into_parts()` and flush/drain `parts.read_buf` into the target/local stream *before* starting `copy_bidirectional` or UDP frame reads. This guarantees pipelined bytes (e.g. an immediate banner following `OpenOk`) are never lost in codec read-ahead buffers.

### Control stream messages

| Dir | Message | Purpose |
|---|---|---|
| C→S | `Hello { proto_ver, min_proto_ver, token, client_version, os, arch, capabilities }` | Authenticate (`proto_ver = 1`, `capabilities` bitflags e.g. `PROXY_PROTO`, `QUIC_DATAGRAMS`) |
| S→C | `HelloOk { session_id, client_id, server_proto_ver, heartbeat_secs, server_time_unix }` | Auth succeeded; tells client negotiated version and heartbeat interval |
| S→C | `HelloErr { code, message }` | `AuthFailed \| ClientDisabled \| UnsupportedProto \| TooManySessions` |
| S→C | `SyncRules { generation, rules: Vec<Rule> }` | Full authoritative rule set on connect (and resync if needed) |
| S→C | `RuleAdded { generation, rule: Rule }` | Live rule creation or enable |
| S→C | `RuleUpdated { generation, rule: Rule }` | Live target/option change |
| S→C | `RuleRemoved { generation, rule_id }` | Live rule deletion or disable |
| C→S | `RuleStatus { rule_id, state: Active \| Rejected { reason } }` | Client reports ACL/config validation outcome for UI visibility |
| both | `Ping { seq, sent_at_ms }` / `Pong { seq, echoed_at_ms }` | App-level heartbeat (15 s interval, 45 s timeout) + live RTT measurement |
| S→C | `Kick { reason }` | `ReplacedByNewSession \| TokenRevoked \| ClientDisabled \| ServerShutdown` |

**Kick & reconnect semantics**:
- `ServerShutdown` / transient disconnect: client reconnects with exponential backoff + jitter (`1 s → 60 s`).
- `ReplacedByNewSession`: client waits a longer cooldown (`30 s` + jitter) and logs an error warning (prevents tight kick loops if two instances accidentally share one token).
- `TokenRevoked` / `ClientDisabled`: client logs a fatal auth error and either enters a slow poll (`5 min`) or exits with a distinct non-zero exit code (configurable via `exit_on_revoke`, default `false` for service stability or `true` if desired).

### Data stream messages

```rust
enum OpenRequest {
    Tcp { rule_id: String, peer: SocketAddr, local: SocketAddr, proxy_protocol: ProxyProtocol },
    Udp { rule_id: String, peer: SocketAddr },
}

enum OpenResponse {
    Ok,
    Err { code: OpenErrCode }, // Refused | Timeout | DnsFailed | DeniedByAcl | RuleNotFound | TooManyStreams
}
```

- TCP stream after `OpenOk`: raw byte stream (`copy_bidirectional`).
- UDP stream after `OpenOk`: length-prefixed datagrams `[u16 BE len][payload]` (max payload `65,507` bytes) in both directions until stream close.
- Server enforces a bounded **stream-open timeout** (e.g. `10 s`, slightly higher than client dial timeout) waiting for `OpenResponse`; on timeout, server resets the yamux stream and closes the visitor socket.

### Rule payload (sent to client)

```rust
struct Rule {
    id: String,               // e.g. "fwd_01J..."
    proto: Proto,             // Tcp | Udp | Both
    target_host: String,
    target_port: u16,
    proxy_protocol: ProxyProtocol, // Off | V1 | V2
    udp_idle_secs: u32,
    max_conns: u32,
}
```

The client never receives `bind_addr`, `public_port`, or `allow_cidrs`; the server enforces all public-facing policy locally.

---

## 5. Forwarding flows

### TCP

1. Visitor connects to `VPS:public_port`.
2. **Admission pipeline** (ordered to prevent resource exhaustion by blocked IPs):
   - Canonicalize visitor IP (`ip.to_canonical()`, converting `::ffff:a.b.c.d` → `a.b.c.d` on dual-stack sockets).
   - Check per-rule `allow_cidrs`; if denied, drop immediately (`SO_LINGER=0`).
   - Check per-rule/per-IP connection rate limit.
   - Check if owning client has an active `SessionHandle`. If offline, close immediately with `SO_LINGER=0` (visitor gets immediate `ECONNRESET` instead of hanging).
   - Acquire permit from the rule's `Semaphore` (`max_conns`). If exhausted, close immediately (`SO_LINGER=0`) and increment `rejected_max_conns` counter.
3. Server opens a yamux stream to the client (bounded by `max_mux_streams` per session) and sends `OpenRequest::Tcp`.
4. Client looks up `rule_id` in its local `RuleCache`:
   - Resolves `target_host:target_port` via `tokio::net::lookup_host`.
   - Validates every candidate `IpAddr` (canonicalized) against the client target ACL. Filters to permitted `SocketAddr`s; if none pass, replies `OpenErr { DeniedByAcl }`.
   - Dials the **validated `SocketAddr`** directly (never re-resolving the hostname) with `dial_timeout` (`5–10 s`, configurable). Sets `TCP_NODELAY`.
   - If `proxy_protocol` is `V1` or `V2` (TCP-only in v1), writes the PROXY header using canonicalized `peer` and `local` addresses **before** sending `OpenOk` (or immediately before starting `copy_bidirectional` once connected).
5. Client replies `OpenResponse::Ok` (or `OpenErr`). On error, server closes the visitor socket.
6. Both sides run `tokio::io::copy_bidirectional` with a `CountingIo` wrapper updating `Relaxed` atomic byte counters, propagating half-close (`shutdown()`), and enforcing an optional `tcp_idle_secs` timeout (off by default).

### UDP

1. A datagram from peer `P` arrives on a public UDP socket for rule `R`.
2. Canonicalize `P`'s IP for flow-table lookup and CIDR allowlist checks, while retaining the raw `SocketAddr` returned by `recv_from` for `send_to` compatibility on dual-stack sockets.
3. Lookup `(R, canonical_P)` in the sharded flow table:
   - **Hit**: update `last_activity` (`AtomicU64` monotonic seconds) and try-send datagram into the flow's bounded channel (`cap = 64`). If full, drop datagram and increment `udp_dropped_packets` (never block the UDP receive loop!).
   - **Miss**:
     - Check `allow_cidrs` and per-IP flow creation rate limit.
     - Check flow cap (`max_udp_flows_per_rule`, default `4096`). If full, **reject the new flow** and drop the datagram (rejecting new flows prevents an attacker from evicting active legitimate flows).
     - Insert a `Pending` flow entry with a bounded early-datagram buffer (max `32` packets) and spawn a flow task that opens a yamux stream (`OpenRequest::Udp`) with a `10 s` open timeout.
4. Client validates `rule_id`, resolves + ACL-checks target, creates a **connected UDP socket** (`UdpSocket::bind("0.0.0.0:0" / "[::]:0")` + `connect(validated_addr)`) with its own ephemeral port so replies are naturally demultiplexed per flow, and replies `OpenResponse::Ok`.
   - **OS ICMP quirk handling**: On connected UDP sockets, ICMP Port Unreachable produces `ECONNREFUSED` (Linux) or `WSAECONNRESET` (Windows). Client disables `SIO_UDP_CONNRESET` on Windows (or handles transient `ConnectionReset`/`ConnectionRefused` without panicking or tearing down valid NAT traversal flows prematurely).
5. On `OpenOk`, the server flushes queued early datagrams into the stream; on `OpenErr`, the server immediately removes the flow from the flow table.
6. Datagrams travel as `[u16 len][payload]` frames in both directions.
7. Replies are sent from the **same public socket** the datagram arrived on, ensuring the visitor receives packets from the expected `ip:port`.
   - *Multi-IP VPS note*: Binding `0.0.0.0` on a server with multiple public IPs can cause the kernel to pick the wrong source IP on reply; recommend binding an explicit `bind_addr` on multi-homed servers (optional `IP_PKTINFO` / `IPV6_RECVPKTINFO` support can be added if wildcard multi-IP is required).
8. **Idle expiry**: Instead of spawning a timer per packet, a single periodic sweeper task per shard ticks every `5 s`, compares `now - last_activity > udp_idle_secs` (default `60 s`), removes expired entries, and drops their channel/stream, causing the client to close its ephemeral UDP socket cleanly.

Known limitation of the MVP: UDP carried over a TCP-based mux inherits TCP head-of-line blocking on a lossy path. Fine for DNS, WireGuard handshakes, and game lobbies. Latency-sensitive traffic should use the QUIC-datagram transport (Phase 5).

---

## 6. Server design

### Components

| Module | Responsibility |
|---|---|
| `cli` / `config` | `clap` subcommands, TOML config, env var overrides, `SecretString` redaction |
| `proto` | Message types, length-delimited codecs, version/capability negotiation |
| `transport` | `trait Transport { dial / accept → MuxSession }`; `tls_yamux` (MVP), `quic` (Phase 5) |
| `server::control` | Accept loop, pre-auth limits, TLS + token auth, `DashMap<ClientId, SessionHandle>` |
| `server::forward` | **ForwardManager**: port conflict checks, public listeners, flow tables, live bind/unbind |
| `server::store` | SQLite access on a dedicated worker thread / channel, schema migrations, batching |
| `server::web` | `axum` routes, Argon2id login, CSRF/sessions, `askama` templates, SSE events |
| `server::stats` | Atomic counters per rule/client, `/metrics` Prometheus exporter, hourly SQLite rollup |
| `common` | Exponential backoff + jitter, graceful shutdown coordinator, `socket2` helpers, `CountingIo` |

### Behaviours

- **Live reconfiguration & bind-before-commit**:
  1. Web/API validates input, port policy (`allow`/`deny`), and protocol overlap against active rules.
  2. `ForwardManager` checks `(bind_addr, public_port)` overlap: `Both` conflicts with `Tcp`, `Udp`, or `Both`; `0.0.0.0` / `[::]` conflicts with specific interface IPs on the same port/proto.
  3. `ForwardManager` binds the public TCP and/or UDP sockets **first**. Bind errors (`EADDRINUSE`, `EACCES`) are returned directly to the UI/API without mutating SQLite.
  4. Persist the rule to SQLite (inside a transaction with audit log entry). If SQLite fails, drop/unbind the newly bound sockets immediately.
  5. Register the active listener in `ForwardManager` and push `RuleAdded` / `RuleUpdated` / `RuleRemoved` to the owning client if online.
- **Startup reconciliation**: On server boot, bind all enabled rules from SQLite. If a rule fails to bind (e.g. another daemon grabbed the port while `portlink` was stopped), do **not** abort server startup — mark the rule's runtime state as `BindError { message }` and surface it in the Web UI and `/metrics`.
- **Client offline**: Listeners stay bound by default so another process cannot steal the port; incoming TCP connections receive an immediate `SO_LINGER=0` reset and UDP packets are dropped. A per-rule option (`unbind_when_offline`, default `false`) can unbind instead.
- **Duplicate login**: A newer authenticated session for the same `client_id` atomically swaps into `DashMap`, sends `Kick { ReplacedByNewSession }` to the old `SessionHandle`, and cancels its tasks — cleanly resolving half-open stale TCP connections.
- **Presence & DB write batching**: `last_seen_at`, `last_ip`, and `version` are updated in SQLite on connect, disconnect, and a periodic `60 s` flush — never on heartbeats or hot-path packets.
- **Graceful shutdown**: `SIGTERM` / `SIGINT` stops public/control/web acceptors → sends `Kick { ServerShutdown }` to connected clients → cancels listeners and waits up to `shutdown_grace_secs` (default `5 s`) for active streams to drain → flushes stats/WAL checkpoint → exits cleanly.

---

## 7. Client design

- **Config**: `server`, `token`, optional `server_fingerprint` (SPKI SHA-256; if omitted, uses system/WebPKI root CAs for domain certs), `worker_threads` (default `2`), `dial_timeout_secs` (default `8`), `acl`.
- **Session loop**: resolve server → TCP connect (`socket2` keepalive: `idle=15s, interval=5s, count=3`) → TLS 1.3 handshake → `yamux` session → open control stream → `Hello` → `HelloOk` → receive `SyncRules` → validate each rule against ACL & reply `RuleStatus` → spawn ping/pong and accept loops.
- **Per-stream task**: read `OpenRequest`, check `RuleCache` + ACL, resolve & connect to validated IP, write PROXY header if configured, reply `OpenResponse`, pipe bytes.
- **Local target ACL & DNS-rebinding defence**:
  - Default `allow_targets`: `["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]`.
  - Default `deny_targets`: `["169.254.0.0/16", "fe80::/10"]` (blocks cloud metadata / link-local even if broad ranges are added, unless explicitly overridden).
  - Evaluation order: `deny_targets` always wins over `allow_targets`.
  - **TOCTOU prevention**: Resolve `target_host` once, canonicalize each returned `IpAddr`, filter through `deny_targets` / `allow_targets`, and `connect()` directly to the validated `SocketAddr`.
- **Diagnostics**: `portlink client check` runs a one-shot pre-flight test: verifies config parsing, TLS + SPKI fingerprint match, `Hello` authentication, and optional target reachability against the local ACL, then exits `0`/`1`.
- **Deployment**: Runs as a systemd unit, Windows Service, launchd agent, or minimal Docker container.

---

## 8. Web UI and API

Bind: `127.0.0.1:7001` by default (reach via SSH tunnel or WireGuard, or place behind a TLS reverse proxy, or enable optional built-in `[web.tls]` with cert/key).

### Pages (`askama` + `htmx` + SSE)

- **Dashboard**: live online/offline clients, RTT, active TCP connections & UDP flows, aggregate throughput, server uptime.
- **Clients**: create client (displays `plk_...` token **once** alongside a ready-to-paste `client.toml` including `server_fingerprint`), rename, enable/disable, revoke/rotate token (immediately kicks active session), last seen, client version/OS.
- **Forwards**: live table with per-rule runtime status badge (`Active` | `ClientOffline` | `ClientRejected` | `BindError` | `Disabled`), byte/connection counters, and enable toggle. Add/edit form:
  - Client (dropdown)
  - Protocol: `TCP` / `UDP` / `Both`
  - Bind address (server interface selector + `0.0.0.0` / `[::]`) and public port (validated against policy & test-bound)
  - Target: `127.0.0.1` quick option or custom LAN IP/hostname + port
  - Advanced: PROXY protocol (`Off` / `V1` / `V2`), source CIDR allowlist, `max_conns`, `udp_idle_secs`, `unbind_when_offline`
- **Audit log**: filterable timeline of actor, action, target resource, timestamp, and diff/detail.
- **Settings**: change admin password, manage allowed/denied port ranges, default connection/flow limits.

### REST API & Live Updates (`/api/v1/...`)

- `GET /healthz` (unauthenticated liveness) & `GET /readyz` (unauthenticated or local readiness: SQLite + control listener ready).
- `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/password`.
- `GET/POST /api/v1/clients`, `PATCH/DELETE /api/v1/clients/{id}`, `POST /api/v1/clients/{id}/rotate-token`.
- `GET/POST /api/v1/forwards`, `PATCH/DELETE /api/v1/forwards/{id}`, `POST /api/v1/forwards/{id}/toggle`.
- `GET /api/v1/audit`, `GET/PATCH /api/v1/settings`.
- `GET /api/v1/events`: SSE stream pushing debounced updates (`1–2 s` tick for stats + immediate events for client connect/disconnect and rule state changes).

### Web security & headless bootstrap

- **First-run admin bootstrap**: If `admin_users` is empty on first start, use `PORTLINK_ADMIN_PASSWORD` env var (or `--admin-password-file`) if provided; otherwise generate a random 20-char password, hash with Argon2id, and print it once to stdout.
- **Password recovery**: `portlink server reset-password` CLI subcommand resets the admin password offline/via DB.
- **Sessions**: Random 256-bit session IDs stored in an in-memory bounded table (`max_sessions = 64`, `idle_ttl = 12 h`, `max_ttl = 7 d`), sent as `HttpOnly; SameSite=Strict` cookies (plus `Secure` when `[web.tls]` or `behind_tls_proxy = true`). Changing password invalidates all active sessions.
- **CSRF & brute-force protection**: Synchronizer/double-submit CSRF token on HTML forms + `Origin`/`Sec-Fetch-Site` check on mutating API calls; per-IP login rate limiter with exponential backoff.

---

## 9. Data model (SQLite)

Initialized with `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` and embedded SQL migrations (`migrations/0001_init.sql`, ...).

```sql
CREATE TABLE clients (
    id           TEXT PRIMARY KEY,        -- 16-char base62 / ULID (no underscores)
    name         TEXT NOT NULL UNIQUE,
    token_hash   BLOB NOT NULL,           -- 32-byte SHA-256 of raw token
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER,
    last_ip      TEXT,
    version      TEXT
);

CREATE TABLE forwards (
    id                  TEXT PRIMARY KEY, -- e.g. ULID
    client_id           TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    proto               TEXT NOT NULL CHECK (proto IN ('tcp', 'udp', 'both')),
    bind_addr           TEXT NOT NULL,
    public_port         INTEGER NOT NULL CHECK (public_port BETWEEN 1 AND 65535),
    target_host         TEXT NOT NULL,
    target_port         INTEGER NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    proxy_protocol      TEXT NOT NULL DEFAULT 'off' CHECK (proxy_protocol IN ('off', 'v1', 'v2')),
    allow_cidrs         TEXT NOT NULL DEFAULT '[]', -- JSON array of CIDR strings
    max_conns           INTEGER NOT NULL DEFAULT 2048,
    udp_idle_secs       INTEGER NOT NULL DEFAULT 60,
    unbind_when_offline INTEGER NOT NULL DEFAULT 0,
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          INTEGER NOT NULL
);

CREATE TABLE admin_users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,          -- PHC Argon2id string
    created_at    INTEGER NOT NULL
);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_id   TEXT,
    detail_json TEXT NOT NULL
);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE traffic_hourly (
    hour_ts   INTEGER NOT NULL,
    rule_id   TEXT NOT NULL REFERENCES forwards(id) ON DELETE CASCADE,
    rx_bytes  INTEGER NOT NULL DEFAULT 0,
    tx_bytes  INTEGER NOT NULL DEFAULT 0,
    conns     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour_ts, rule_id)
);
```

*Note on port uniqueness*: Because `'both'` overlaps `'tcp'` and `'udp'` (and `0.0.0.0` overlaps specific IPv4 addresses), conflict detection is enforced in `ForwardManager` **before** inserting/updating SQLite, rather than relying solely on a SQL `UNIQUE(bind_addr, public_port, proto)` constraint that misses `'both'` vs `'tcp'` collisions. An additional `UNIQUE(bind_addr, public_port, proto)` or partial unique index on `enabled = 1` may still guard exact duplicates.

---

## 10. Security

1. **Transport**: TLS 1.3 only via `rustls` (no TLS 1.2 fallback). On first run in `self_signed` mode, the server generates an ECDSA P-256 cert (`rcgen`) in `data_dir` (key file mode `0600`) and prints its SPKI SHA-256 fingerprint (`sha256:<hex>`). Clients pin the SPKI SHA-256 via a custom `ServerCertVerifier` (independent of hostname/SAN changes). If using a domain + CA-issued cert (`mode = "files"`), clients may omit `server_fingerprint` to validate via WebPKI roots or still pin the SPKI.
2. **Client token format & verification**:
   - Format: `plk_<client_id>_<secret>` where `<client_id>` contains strictly `[0-9A-Za-z]` (no `_`, making parsing unambiguous) and `<secret>` is 32 random bytes (`base64url` unpadded).
   - Server parses `<client_id>`, looks up `clients.token_hash`, computes `SHA-256(raw_token)` (256-bit high-entropy secret makes fast SHA-256 immune to brute-force while preventing Argon2 CPU DoS on `:7000`), and compares in constant time (`subtle::ConstantTimeEq`).
   - Revocation or disabling takes effect immediately by sending `Kick` and closing the active `SessionHandle`.
3. **Pre-auth hardening**: `5 s` TLS + `Hello` deadline, `64 KiB` max pre-auth frame, `Semaphore` capping concurrent unauthenticated handshakes (e.g. `128`), and per-IP auth-failure backoff/rate limiting.
4. **Port policy**: Server-wide allow/deny ranges (`[ports]`). Control (`7000`) and web (`7001`) ports are unconditionally reserved. Optional per-client allowed port ranges.
5. **Blast-radius limits**: Client-side post-DNS target ACL (§7), per-rule `max_conns`, per-rule `max_udp_flows_per_rule`, and per-session `max_mux_streams` (e.g. `8192`).
6. **Abuse control**: Per-rule source CIDR allowlist (`allow_cidrs`) and per-IP connection/flow rate limiting.
7. **Secret hygiene**: Wrapper type (`SecretString`) with redacted `Debug`/`Display` so tokens and passwords are never emitted in `tracing` logs.
8. **Process hardening**: systemd unit with `DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `AmbientCapabilities=CAP_NET_BIND_SERVICE` when binding ports `< 1024`. `#![forbid(unsafe_code)]` crate-wide except in the isolated `common::sockets` module if any raw socket options require it (note: `socket2` covers `SO_REUSEPORT`, `SO_LINGER`, keepalive, and buffer sizing safely on Unix/Windows without custom `unsafe`!).
9. **Supply chain**: `cargo deny` (licenses + advisories) and `cargo audit` in CI with committed `Cargo.lock`.

---

## 11. CLI and Configuration

### CLI subcommands

Config precedence: **CLI flags > environment variables (`PORTLINK_*`) > TOML config file > defaults**.

```text
portlink server [--config /etc/portlink/server.toml] [--print-fingerprint]
portlink server reset-password [--config ...] [--username admin]
portlink client [--config /etc/portlink/client.toml]
portlink client check [--config ...] [--target 127.0.0.1:80]
portlink version
```

### Configuration examples

**Server** (`/etc/portlink/server.toml`)

```toml
[server]
control_bind        = "0.0.0.0:7000"
data_dir            = "/var/lib/portlink"
worker_threads      = 0                # 0 = number of CPUs
shutdown_grace_secs = 5
log_format          = "pretty"         # "pretty" | "json"

[tls]
mode      = "self_signed"              # "self_signed" | "files"
cert_path = ""                         # required when mode = "files"
key_path  = ""

[web]
bind             = "127.0.0.1:7001"
behind_tls_proxy = false               # sets Secure cookie flag if behind Caddy/Nginx

[ports]
allow = ["1024-65535", "80", "443"]
deny  = ["7000", "7001"]

[limits]
max_conns_per_rule_default = 2048
max_udp_flows_per_rule     = 4096
max_mux_streams_per_client = 8192
max_preauth_conns          = 128
```

**Client** (`/etc/portlink/client.toml`)

```toml
[client]
server             = "vps.example.com:7000"
token              = "plk_01JXYZ_..."
server_fingerprint = "sha256:ab12..."  # optional if server uses a public CA cert
worker_threads     = 2
dial_timeout_secs  = 8
log_format         = "pretty"

[acl]
allow_targets = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
deny_targets  = ["169.254.0.0/16", "fe80::/10"]
```

**Bootstrap flow**

1. Install and start `portlink server`. It prints the initial admin password (unless `PORTLINK_ADMIN_PASSWORD` is set) and the TLS SPKI fingerprint.
2. Open the Web UI (e.g., via `ssh -L 7001:127.0.0.1:7001 vps`) → *Clients* → *New client* → copy the generated `client.toml` snippet.
3. Run `portlink client check` to confirm TLS pin, token auth, and target ACL, then start `portlink client` as a service. It appears **online** in the UI.
4. *Forwards* → *Add*: `:8080` → client → `127.0.0.1:80` (or `192.168.1.50:80`).

---

## 12. Performance, Observability, and Multithreading

| Area | Plan |
|---|---|
| Tokio workers | Server: one per core (`0` = auto). Client: `1–2` (configurable) |
| TCP accept | One accept task per listener. `SO_REUSEPORT` per-core acceptors only if profiling shows accept contention |
| TCP copy | `copy_bidirectional` with `TCP_NODELAY`, `32–64 KiB` buffers, `Relaxed` atomic byte counters |
| UDP receive (MVP → Phase 5) | MVP: 1 UDP socket per rule. Phase 5 (Linux): **N sockets per UDP port using `SO_REUSEPORT`** (`N = cores`) so kernel 4-tuple hashing pins each flow to one worker shard |
| UDP syscalls | Optional batching (`recvmmsg`/`sendmmsg`/GSO) via `quinn-udp` in Phase 5 |
| Flow table | Sharded `DashMap` keyed by `(rule_id, canonical_peer_addr)`; `5 s` coarse sweeper per shard |
| Mux windows | Raise `yamux` `max_buffer_size` / receive window (`1–4 MiB` per stream, `16+ MiB` connection) so high-BDP links aren't window-limited |
| Allocation | `mimalloc`; pooled `BytesMut` slabs for UDP frames (small `2 KiB` slab + `64 KiB` fallback, zero per-packet `Vec` allocations) |
| Blocking work | SQLite on dedicated worker thread; Argon2id on `spawn_blocking`; never block Tokio I/O workers |
| Build profile | `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true` |

### Metrics (`/metrics`, low-cardinality labels only)

Never use `peer_ip` as a Prometheus label (cardinality explosion). Permitted labels: `client_id`, `rule_id`, `proto` (`tcp`/`udp`), `status`.

- `portlink_client_online{client_id}` (gauge `0|1`)
- `portlink_client_rtt_seconds{client_id}` (gauge)
- `portlink_active_connections{rule_id}` (gauge)
- `portlink_connections_total{rule_id, status}` (`ok|offline|acl_denied|max_conns|open_err`)
- `portlink_udp_flows_active{rule_id}` (gauge)
- `portlink_udp_packets_dropped_total{rule_id, reason}` (`channel_full|flow_cap|acl_denied`)
- `portlink_bytes_total{rule_id, proto, dir}` (`rx|tx`)
- `portlink_rule_state{rule_id, state}` (`active|bind_error|client_rejected|disabled`)

### Targets to validate (goals, not guarantees)

- Release binary: client-only under ~4 MB, full server under ~10 MB.
- Idle server RSS under ~20 MB, and under ~50 MB at 1,000 concurrent connections.
- Saturate a 1 Gbit/s link on a 2-vCPU VPS for TCP.

### QUIC transport (Phase 5)

- `quinn` with bidirectional QUIC streams for TCP and **QUIC datagrams for UDP** (4-byte `flow_id` prefix negotiated via control stream `OpenUdpOk { flow_id }`).
- Client tries QUIC (`7000/udp`) first with a short race/fallback timer (`~2 s`) to TLS+TCP (`7000/tcp`) if UDP is blocked by a firewall.
- Oversized UDP datagrams exceeding QUIC path MTU (`~1200 B`) either fall back to a per-flow stream or drop per a configurable rule policy (`oversize_udp = "stream" | "drop"`).

---

## 13. Project layout and Cargo features

```text
portlink/
├─ Cargo.toml                  # features: default = ["server", "client"], quic, tls-web
├─ src/
│  ├─ main.rs                  # CLI entry, runtime setup, mimalloc
│  ├─ config.rs                # TOML + env + CLI merge, SecretString
│  ├─ proto/                   # messages, codecs, version/capabilities
│  ├─ transport/               # mod.rs (Transport/MuxSession traits), tls_yamux.rs, quic.rs
│  ├─ common/                  # backoff, shutdown, sockets, counting_io, cidr, proxy_proto
│  ├─ client/                  # session.rs, rules.rs, tcp.rs, udp.rs, acl.rs, check.rs
│  └─ server/
│     ├─ control.rs            # pre-auth, auth, session registry, rule push
│     ├─ forward.rs            # ForwardManager, TCP accept, UDP flow table + sweeper
│     ├─ stats.rs              # atomics, Prometheus /metrics, hourly rollup
│     ├─ store.rs              # SQLite worker thread + migrations
│     └─ web/                  # routes.rs, auth.rs, csrf.rs, sse.rs, templates/, static/
├─ migrations/                 # 0001_init.sql, ...
├─ tests/                      # integration tests
├─ deploy/                     # systemd units, Dockerfile, example configs
└─ .github/workflows/          # CI: fmt, clippy, test, deny, release builds
```

### Feature gating

- `client`: `tokio`, `tokio-rustls`/`rustls` (`ring`), `yamux`, `tokio-util`, `postcard`/`serde`, `socket2`, `bytes`, `dashmap`, `clap`, `tracing`, `mimalloc`, `thiserror`/`anyhow`. **Zero C/SQLite dependencies.**
- `server`: adds `rcgen`, `axum`, `tower-http`, `askama`, `rusqlite` (`bundled`), `argon2`, `sha2`, `subtle`, `rand`, `ipnet`.
- `quic`: adds `quinn`, `quinn-udp` (Phase 5).
- `tls-web`: enables optional native TLS on the web UI listener.

**Build targets**: `x86_64` and `aarch64` Linux (musl static via `cross` or `cargo-zigbuild`), plus native Windows and macOS binaries for the client.

---

## 14. Milestones

Rough single-developer estimates.

| Phase | Scope | Done when | Est. |
|---|---|---|---|
| **0. Foundations** | Repo, CI, Cargo features, CLI, config/env merge, `SecretString`, logging, `proto` types + codecs, `Transport` trait | CI green (`fmt`, `clippy`, `test`, `deny`), `server`/`client` parse config and start | 1–2 d |
| **1. TCP MVP** | TLS 1.3 + SPKI pinning, `yamux` + `compat` bridge, token auth, control stream, `Framed::into_parts` handoff, static TOML rules, TCP forward, heartbeats, reconnect/kick handling | `curl` & `ssh` through `VPS:8080` reach `client`; immediate banner protocols work; client restart auto-recovers; `iperf3` hits target | 4–6 d |
| **2. UDP** | Stream-per-flow UDP, pending-flow buffer, sharded flow table + `5 s` sweeper, flow cap, ICMP/Windows `SIO_UDP_CONNRESET` handling | DNS and WireGuard-handshake traffic work reliably; flow cap & idle expiry enforced | 3–4 d |
| **3. Management** | SQLite (WAL + migrations + worker thread), bind-before-commit `ForwardManager`, live rule push + `RuleStatus`, web UI + JSON API + SSE, Argon2id + CSRF + sessions, audit log | Add/edit/delete a rule in UI and it takes effect `< 1 s` with no restarts; overlap/bind errors surface cleanly | 6–8 d |
| **4. Hardening & ops** | Post-DNS target ACL (anti-rebinding + metadata block), PROXY protocol v1/v2, source CIDR allowlists, per-IP rate limits, `portlink client check`, `/metrics`, `/healthz`, systemd/Docker, release CI | Security checklist (§10) verified; tagged static release artifacts built | 4–5 d |
| **5. Performance** | `SO_REUSEPORT` UDP sockets (Linux), pooled UDP slabs, `yamux` window tuning, profiling, `quinn-udp` batching, **QUIC transport with datagrams + TCP fallback** | Benchmarks meet §12 targets; UDP latency measurably improved under `tc netem` packet loss | 5–8 d |
| **6. Extras (optional)** | `portlink ctl` CLI, multi-admin/roles, per-rule bandwidth shaping, HTTP host / SNI routing, port-range rules, pre-opened idle stream pool | n/a | as needed |

Suggested order inside Phase 1: wire codec + `into_parts()` unit test → TLS handshake with SPKI pinning → `yamux` session + `compat` → control stream (`Hello` + `Ping`/`Pong`) → one hard-coded TCP rule → reconnect/kick state machine → TOML static rules.

---

## 15. Testing and benchmarking

**Unit and property tests**

- `proto` codec round-trips, frame size limit rejection, `Framed::into_parts()` leftover-byte preservation, and malformed-input fuzzing (`proptest` + `cargo-fuzz` on the pre-auth parser).
- Token parsing/hashing, CIDR canonicalization (`::ffff:a.b.c.d`), port-policy overlap (`Both` vs `Tcp`/`Udp`, `0.0.0.0` vs specific IP).
- Client ACL evaluation (including `deny_targets` precedence over `allow_targets`).
- UDP flow-table insertion, pending queue bounds, and shard sweeper expiry.

**Integration tests** (server and client in-process on ephemeral ports, `#[tokio::test]`)

- TCP echo, immediate-server-banner protocol (e.g., fake SSH banner right after `OpenOk`), and large transfer verified by SHA-256 hash.
- Half-close (`shutdown(Write)`) propagation in both directions.
- PROXY protocol v1 and v2 header byte-level verification (IPv4, IPv6, and IPv4-mapped IPv6).
- UDP echo, multiple concurrent peers, flow cap enforcement, idle expiry, and ICMP unreachable resilience.
- Concurrency stress (e.g., 5,000 simultaneous connections) and slow-loris / pre-auth timeout enforcement.
- Lifecycle: client reconnect, server killed mid-transfer, duplicate session replacement, token revoked mid-session.
- Failure paths: auth failure, target unreachable, DNS-rebinding/ACL denial, port already in use during live add & server startup.

**Load and network tests**

- `iperf3` (TCP and UDP), `wrk`/`hey` against a real HTTP target, `tc netem` for latency/jitter/packet loss.
- Baseline comparison against direct connection, `frp`, and `rathole`.
- 24 h soak test with connection churn, tracking RSS growth, goroutine/task counts, and open file descriptors.

**CI**: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, feature-matrix builds (`--no-default-features --features client`, `--features server`), tests on Linux + Windows, `cargo deny`, `cargo audit`.

---

## 16. Deployment notes (VPS)

- systemd unit with `LimitNOFILE=1048576`, `Restart=always`, `RestartSec=2`, and sandboxing options from §10.
- Sysctl tuning: `net.core.somaxconn=4096`, `net.core.rmem_max` / `wmem_max` (for high-rate UDP buffers), and widened `net.ipv4.ip_local_port_range`.
- Host firewall (`nftables`/`ufw`): allow `7000/tcp` (plus `7000/udp` once QUIC is enabled) and forwarded public ports; keep `7001/tcp` closed to the internet.
- Docker image: `FROM scratch` (or `distroless/static`) containing the static musl binary; mount `/var/lib/portlink` for SQLite + TLS key persistence.
- Backups: SQLite online backup (`sqlite3 ... ".backup ..."`) or periodic snapshot of `data_dir` (SQLite DB + generated `cert.pem`/`key.pem`).

---

## 17. Risks and mitigations

| Risk | Mitigation |
|---|---|
| `yamux` windows limit throughput on high-latency paths | Tune stream/connection windows (`1–4 MiB` / `16+ MiB`) and benchmark early in Phase 1 |
| Codec read-ahead drops bytes sent right after `OpenTcp`/`OpenOk` | Mandatory `Framed::into_parts()` handoff draining `read_buf` + dedicated integration test |
| UDP over a TCP mux adds latency under packet loss | Documented MVP limitation; QUIC datagram transport in Phase 5 |
| Compromised server pivots into client LAN or cloud metadata | Post-DNS ACL validation + connect-by-resolved-IP; block `169.254.0.0/16` & `fe80::/10` by default |
| Pre-auth DoS or Argon2 CPU exhaustion on `:7000` | `5 s` deadline, `64 KiB` frame cap, pre-auth semaphore, fast SHA-256 on 256-bit client tokens |
| Port conflicts (`Both` vs `Tcp`, `0.0.0.0` vs IP) or DB/runtime drift | Overlap validation + bind-before-commit in `ForwardManager`; startup errors marked `BindError` |
| Windows/Linux ICMP `ECONNRESET` kills connected UDP flows | Disable `SIO_UDP_CONNRESET` on Windows; handle transient `ConnectionRefused`/`ConnectionReset` |
| Dual-stack `::ffff:a.b.c.d` bypasses IPv4 CIDR allowlists/ACLs | Canonicalize `IpAddr` everywhere before CIDR, ACL, and PROXY header checks |
| NAT mappings expire on idle clients | `15 s` app heartbeat + `socket2` TCP keepalive |
| SQLite or Argon2 stalling async I/O workers | Dedicated SQLite worker thread + `spawn_blocking` for Argon2id |
| Scope creep (L7 routing, clustering) | Explicitly isolated in Phase 6 / Non-goals |

---

## 18. Open questions to confirm before Phase 1

*(Recommended defaults shown in bold — if no changes needed, Phase 0 can start with these.)*

1. **Persistence**: **SQLite (`rusqlite` bundled, server-only)** as planned for ACID migrations and audit logs, or a single atomic JSON/TOML state file for zero C dependencies on the server too?
2. **Web UI exposure**: **Localhost-only (`127.0.0.1:7001`, via SSH/WireGuard/reverse proxy)** as the default, or built-in TLS enabled by default for public exposure?
3. **Transport priority**: **Ship TLS 1.3 + `yamux` over TCP first** (works behind strict corporate/hotel firewalls) and add QUIC in Phase 5, or go QUIC-first?
4. **Server platform**: **Linux-only for `SO_REUSEPORT` UDP scaling** (with basic single-socket UDP working on macOS/Windows dev machines), and Windows/macOS/Linux for the client?
5. **Scale expectation**: Roughly how many clients/rules and peak throughput (e.g., **10–50 clients, <100 rules, up to 1 Gbit/s**)? Confirms whether Phase 5 batching/QUIC is urgent or optional.
