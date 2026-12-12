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

Unauthenticated health endpoints are available at `/healthz` and `/readyz`; Prometheus metrics are at `/metrics`.

## Repository layout

- `src/common/`, `src/proto/`, `src/transport/` — shared networking utilities, wire protocol, and TLS 1.3 + yamux transport
- `src/client/` — NAT-friendly reverse-tunnel client (`--features client`)
- `src/server/` — control plane, TCP/UDP forwarders, SQLite store, and modular web console (`src/server/web/`) (`--features server`)
- `templates/` and `static/` — Askama HTML templates and embedded CSS/JS assets served with strict CSP
- `migrations/` — SQLite schema migrations
- `examples/` — documented starter `server.toml` and `client.toml` templates
- `tests/` — end-to-end TCP, UDP, and management API integration tests

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo check --no-default-features --features client
cargo check --no-default-features --features server
```

The full server and integration suite runs on Linux CI. Windows CI checks, lints, and tests the client-only build. Dependency advisories, licenses, bans, and sources are checked with `cargo-deny`. See [AGENTS.md](AGENTS.md) for repository contribution guidelines and [portlink-plan.md](portlink-plan.md) for the architecture and roadmap.
