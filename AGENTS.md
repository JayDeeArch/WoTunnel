# Repository Guidelines

## Project Structure & Module Organization

PortLink is a Rust 2024 reverse TCP/UDP forwarder. The server is supported on Linux; the client is supported on Linux and Windows. Entry points are `src/lib.rs` and `src/main.rs`. Shared utilities, protocol code, and transports live in `src/common/`, `src/proto/`, and `src/transport/`; feature-gated client and server modules live in `src/client/` and `src/server/` (with the embedded web console split across `src/server/web/{api,assets,auth,error,metrics,pages,routes,views}.rs`). Integration tests are in `tests/`. Database migrations are in `migrations/`, Askama templates in `templates/`, embedded UI assets in `static/`, starter configs in `examples/`, and the architecture roadmap in `portlink-plan.md`.

## Build, Test, and Development Commands

- `cargo build` builds the default client and server binary.
- `cargo run -- --help` shows CLI help; use `cargo run -- <command>` to start a configured mode.
- `cargo test --all-targets --all-features` runs unit and integration tests, matching CI.
- `cargo fmt --all -- --check` checks Rust formatting; run `cargo fmt --all` to apply it.
- On Linux, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-targets --all-features` check the full server/client build.
- On Windows, use `cargo check --no-default-features --features client`, `cargo clippy --all-targets --no-default-features --features client -- -D warnings`, and `cargo test --all-targets --no-default-features --features client` for the supported client build.
- Linux CI also checks the server-only feature build with `cargo check --no-default-features --features server`.

## Coding Style & Naming Conventions

Use stable Rust 1.89+ and edition 2024 conventions enforced by `rustfmt`. Use four-space indentation, `snake_case` for modules/functions/variables, and `UpperCamelCase` for types/traits. Keep client/server code behind their Cargo feature flags. Unsafe code is forbidden.

## Testing Guidelines

Add unit tests alongside covered code and end-to-end tests in `tests/`, with descriptive `snake_case` names. Exercise TCP and UDP paths when forwarding changes. CI runs server integration tests on Linux and client-only checks on Windows, plus `cargo-deny` for advisories, licenses, bans, and sources. No coverage threshold is configured.

## Commit & Pull Request Guidelines

Recent commits use short Conventional Commit-style subjects, e.g. `feat: implement Phase 2 UDP forwarding ...` and `docs: add ...`. Use a type prefix (`feat`, `fix`, `docs`, `test`, `refactor`) and concise summary. Pull requests should explain the change, link related issues, note configuration or compatibility effects, and report test results. Include screenshots for visual changes.

## Security & Configuration

Keep credentials, private keys, local config, and runtime databases out of commits; `.gitignore` excludes common secret and state files. Use environment variables or local config for sensitive values, and never log secrets.
