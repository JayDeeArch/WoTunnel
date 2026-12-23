# PortLink

PortLink is a lightweight reverse TCP/UDP forwarder. A public Linux server accepts outbound connections from clients behind NAT or firewalls, then exposes configured server-side ports and forwards traffic to services reachable by a client. The client resolves and connects to the target, so targets can be on the client machine or its LAN.

The control connection uses TLS 1.3 with optional SPKI fingerprint pinning and yamux multiplexing. The server includes a web UI, JSON API, live rule updates, and SQLite persistence.

## Platform support

| Component | Supported platforms |
| --- | --- |
| Server | Linux |
| Client | Linux and Windows |

Use Rust 1.89 or newer (edition 2024). The default Cargo features include both client and server. On Windows, build with only the client feature.

## Build

```sh
# Full build (server and client)
cargo build --release

# Linux server
cargo build --release --no-default-features --features server,mimalloc

# Linux or Windows client
cargo build --release --no-default-features --features client
```

The binary is at `target/release/portlink` on Linux or `target/release/portlink.exe` on Windows.

## Install or update from a package

PortLink is published as a Cargo package on crates.io, and tagged releases also attach standalone binaries to GitHub Releases. Install it with Cargo and update it later with the same command plus `--force`:

```sh
# Full build (Linux server and client)
cargo install portlink --locked

# Client-only build (Windows or Linux)
cargo install portlink --locked --no-default-features --features client

# Update an existing installation to the latest published release
cargo install portlink --locked --force
```

On Windows, update a client-only installation with:

```powershell
cargo install portlink --locked --force --no-default-features --features client
```

## Run a server

Start from [examples/server.toml.example](examples/server.toml.example) or create `server.toml`:

```toml
[server]
control_bind = "0.0.0.0:7000"
data_dir = "/var/lib/portlink"
worker_threads = 0

[web]
bind = "127.0.0.1:7001"
behind_tls_proxy = false
```

Start the server:

```sh
portlink server --config server.toml
```

On first start, PortLink creates its SQLite database and self-signed control-channel certificate. It prints the SPKI fingerprint and a randomly generated initial admin password once. Save both securely. You can set `PORTLINK_ADMIN_PASSWORD` before first start to choose the initial password. To reset it later, run `portlink server reset-password --config server.toml`.

The management UI listens on loopback by default. Reach it with an SSH tunnel (`ssh -L 7001:127.0.0.1:7001 user@server`) or place it behind an HTTPS reverse proxy and set `behind_tls_proxy = true`. Avoid exposing the plain HTTP UI directly to the internet. The control listener normally needs inbound TCP port `7000`; public ports for forwards must also be allowed by the host and network firewalls.

## TLS identity and certificate renewal

For self-signed TLS, PortLink stores the control identity as `cert.pem` and
`key.pem` in the data directory. The HTTPS proxy uses `https_cert.pem` and
`https_key.pem`. Generated files are synchronized and published individually
without overwriting an existing file; private keys are created with mode
`0600` on Linux. An interrupted creation may leave only one file. Startup
then refuses to replace the identity. Restore the original matching pair
from backup rather than deleting the remaining file.

At startup, PortLink logs the leaf certificate's expiration time and warns
if it is not currently valid or expires within 30 days. These diagnostics
do not change certificate pinning or normal certificate verification.

Renew certificates during a planned stop. Back up the current certificate
and key securely, then obtain a replacement certificate using the **same
existing private key** when retaining a pinned control identity is required.
Use the appropriate subject alternative names for the deployment. Compare
the SHA-256 SPKI fingerprints of both certificates before replacing the
certificate: for example, use
`openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256`
and repeat with the staged replacement. They must match if the control
fingerprint is to remain unchanged. Validate the matching private key and
certificate, stage the certificate in the same directory, replace it
atomically, and restart. For CA-managed (including HTTPS) certificates,
follow the issuer's renewal process. If the private key is deliberately
rotated, coordinate the new verified SPKI fingerprint with clients before
restarting; never disable pinning merely to recover connectivity.

## Offline backup and restore

Stop PortLink before both operations so that its database and TLS identity
cannot change independently. Use a private, trusted parent directory for
the backup. The destination directory must not exist.

```sh
portlink backup --from /var/lib/portlink --to /secure/backups/portlink-2026-12-23
portlink restore --from /secure/backups/portlink-2026-12-23 --to /var/lib/portlink-restored
```

The backup includes a consistent SQLite snapshot (including committed WAL
data) and any managed control and HTTPS certificate/key pairs. Both commands
check SQLite integrity, foreign keys, schema version and matching TLS
keys/certificates. They create the new directory and files with restrictive
permissions on Linux and never overwrite an existing destination. A
failed or interrupted command leaves a private directory marked
`.portlink-incomplete`. Startup and subsequent snapshots reject this
marker. Discard such a destination manually and rerun into a new one
instead of using it.

Backups contain private keys, password hashes, token hashes and other
sensitive data. They are **not encrypted**; store them securely. The backup
does not include server TOML, environment variables, or TLS files configured
outside the managed data directory. Back these up separately, including
externally managed HTTPS certificates. If the control TLS identity is
external, use `--external-tls` on both commands to permit its absence.

Restore does not start PortLink. Keep the old data directory until you have
verified the restored instance. Set `server.data_dir` in your server TOML to
the new directory, ensure the service account can read it, and verify your
original SPKI fingerprint before reconnecting clients.

## Connect a client

In the web UI, sign in and create a client. Copy its generated snippet (or start from [examples/client.toml.example](examples/client.toml.example)) into `client.toml`:

```toml
[client]
server = "your-server.example.com:7000"
token = "plk_CLIENTID_RANDOMSECRET"
server_fingerprint = "sha256:YOUR_SERVER_FINGERPRINT"
worker_threads = 2
exit_on_revoke = true
```

Keep the token private. The server stores its hash; the raw token is shown only when the client is created or its token is rotated.

Check connectivity, then run the client:

```sh
portlink client check --config client.toml
portlink client --config client.toml
```

Windows PowerShell example:

```powershell
.\target\release\portlink.exe client check --config .\client.toml
.\target\release\portlink.exe client --config .\client.toml
```

The client initiates the connection to the server, so it does not need an inbound firewall rule. Its default target ACL permits loopback and private LAN addresses and blocks link-local and cloud metadata ranges. Adjust `[acl]` only when the service you need is outside those ranges.

## Create a forward

Once the client appears online, open **Forwards** in the web UI to add, edit, filter, toggle, or delete rules live. Choose TCP, UDP, or both; a public bind address and port on the server; optional source CIDR restrictions; PROXY protocol (v1/v2); and the target host and port reachable from the client. The server binds the public listener and pushes the rule to the client without a restart. Confirm the selected public port is permitted by the server port policy (editable under **Settings**) and is reachable through your firewall.

## Check configuration before startup

Validate a TOML file and the current shell's environment overrides without
opening ports, connecting to a server, or installing a service:

```sh
portlink config-check --mode server --config server.toml
portlink config-check --mode client --config client.toml
```

Unknown TOML keys (including nested fields and individual array entries) warn on
stderr and are otherwise ignored for compatibility. To make typos fail validation,
add `--strict` to either `config-check` command. Neither mode prints unknown values.

A missing or invalid config exits nonzero. This checks configuration, not
whether runtime resources are available (for example, TLS files or bind ports).
Use `portlink client check` separately to test connectivity and authentication.

## Preview static configuration reconciliation

Before restarting with changes to static clients, forwards or HTTPS routes:

```sh
portlink server preview-config --config server.toml
```

This reads the existing SQLite database in a read-only transaction and prints
JSON dispositions and differing field names (never actual token values or
hashes). No migrations, rule writes, listener binds, or service starts occur.
A missing database is treated as an empty initial installation; an existing
database must have the current schema. Run against a stopped server for a
stable view of its data directory.

Startup inserts new static clients and updates existing clients by ID.
Existing forwards and HTTPS routes with the same IDs remain database-managed:
differing TOML fields are reported as `database_rule_preserved` rather than
overwritten. Database-only records are retained, never silently deleted.
The preview also warns of possible name, hostname, ID and listener conflicts;
it cannot verify OS port availability or remote client connectivity.

## Run as a service (auto-start at boot)

PortLink can install itself with the operating system service manager so it starts automatically at boot and restarts if it exits. The service name defaults to `portlink`; pass `--name` to run additional instances (for example `--name portlink-client`). Available controls are `install`, `uninstall`, `start`, `stop`, `restart`, and `status`.

Linux (systemd), run as root or with `sudo`:

```sh
sudo portlink service install --mode server --config /etc/portlink/server.toml
sudo portlink service status
sudo portlink service restart
sudo portlink service uninstall
```

This writes `/etc/systemd/system/portlink.service`, enables it for boot (`WantedBy=multi-user.target`), and starts it immediately with automatic restart. The server unit grants `CAP_NET_BIND_SERVICE` so privileged ports work; output is captured by the systemd journal (`journalctl -u portlink`).

Windows (run PowerShell as Administrator):

```powershell
portlink.exe service install --mode client --config C:\ProgramData\PortLink\client.toml
portlink.exe service status
portlink.exe service restart
portlink.exe service uninstall
```

This registers an automatically starting Windows service that runs as `LocalSystem` and restarts after failures. When started as a service, PortLink sets its working directory to the config file's directory, so absolute paths are still recommended inside the config. Services have no attached console, so use `portlink client check --config ...` for interactive diagnostics.

## Built-in HTTPS reverse proxy (tunneled web services)

PortLink includes an optional built-in HTTPS reverse proxy that terminates TLS 1.2/1.3 on `:443` (with optional `:80` → HTTPS `308` redirects) and routes incoming HTTP/1.1 and WebSocket traffic by `Host` / SNI hostname (exact domains like `app.example.com` or single-level wildcards like `*.example.com`) to any connected client:

```toml
[https_proxy]
enabled = true
https_bind = "0.0.0.0:443"
http_bind = "0.0.0.0:80"

[https_proxy.tls]
mode = "files" # or "self_signed" for local testing
cert_path = "/etc/letsencrypt/live/example.com/fullchain.pem"
key_path = "/etc/letsencrypt/live/example.com/privkey.pem"
```

Once enabled, manage domain routes live under **HTTPS Proxy** in the web UI (or via `[[https_routes]]` in `server.toml`). PortLink injects `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto: https`, and `X-Forwarded-Host`, supports per-route source CIDR allowlists, and reuses the existing client ACL without requiring client upgrades.

## External HTTPS reverse proxy for the Web UI

To expose PortLink's own management console over HTTPS, set `behind_tls_proxy = true` (and `trusted_proxies`) under `[web]` in `server.toml`. This enables `Secure` cookies, `Strict-Transport-Security` (HSTS), unbuffered SSE (`X-Accel-Buffering: no`), and anti-spoofing `X-Forwarded-For` IP extraction for login rate limiting.

Ready-to-use deployment templates are provided in `deploy/`:
- **Caddy (automatic Let's Encrypt HTTPS)**: [deploy/Caddyfile](deploy/Caddyfile)
- **Nginx**: [deploy/nginx.conf](deploy/nginx.conf)
- **Docker Compose (PortLink + Caddy)**: [deploy/docker-compose.yml](deploy/docker-compose.yml) and [deploy/Dockerfile](deploy/Dockerfile)

Unauthenticated health endpoints are available at `/healthz` and `/readyz`; Prometheus metrics are at `/metrics`.

## Audit history

The Audit Log page supports server-side search, older-page navigation and
JSON export of the selected page. The authenticated API retains the legacy
`GET /api/v1/audit` response; use `GET /api/v1/audit/page` or
`GET /api/v1/audit/export` with optional `search`, `before` and `limit`
(default 100, maximum 200). Pass the response's `next_before` as the next
request's `before` until it is null, including when a sparse search returns
no matches in a scanned page. Exports contain sensitive audit details.

Retention is opt-in. An authenticated administrator can POST
`{"keep_days":90,"confirm":true}` to `/api/v1/audit/prune` with the normal
CSRF header. Each call deletes at most 1,000 records older than the cutoff
and records the deletion in the audit history. Export important history
before pruning; repeat only if additional pruning is desired.

## Repository layout

- `src/common/`, `src/proto/`, `src/transport/` — shared networking utilities, wire protocol, and TLS 1.3 + yamux transport
- `src/client/` — NAT-friendly reverse-tunnel client (`--features client`)
- `src/server/` — control plane, TCP/UDP forwarders, built-in HTTPS reverse proxy (`https_proxy.rs`), SQLite store, and modular web console (`src/server/web/`) (`--features server`)
- `src/service/` — service installation and management for systemd (Linux) and Windows Service Control Manager
- `templates/` and `static/` — Askama HTML templates and embedded CSS/JS assets served with strict CSP
- `migrations/` — SQLite schema migrations
- `deploy/` — Caddy, Nginx, Dockerfile, and Docker Compose HTTPS reverse-proxy setups
- `examples/` — documented starter `server.toml` and `client.toml` templates
- `tests/` — end-to-end TCP, UDP, HTTPS reverse proxy, and management API integration tests

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo check --no-default-features --features client
cargo check --no-default-features --features server
```

The full server and integration suite runs on Linux CI. Windows CI checks, lints, and tests the client-only build. Dependency advisories, licenses, bans, and sources are checked with `cargo-deny`. See [AGENTS.md](AGENTS.md) for repository contribution guidelines and [portlink-plan.md](portlink-plan.md) for the architecture and roadmap.

Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds the platform archives, publishes the GitHub Release, and publishes the `portlink` crate to crates.io (skipping versions that are already published). Configure either a repository secret named `CARGO_REGISTRY_TOKEN` with a crates.io API token, or crates.io Trusted Publishing for this repository and the `release.yml` workflow.
