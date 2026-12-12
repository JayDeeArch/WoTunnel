# Multi-stage Docker image for the PortLink server (Linux)
FROM rust:1.89-slim-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
COPY static ./static
COPY migrations ./migrations

RUN cargo build --release --locked --no-default-features --features server,mimalloc

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/portlink --create-home portlink

COPY --from=builder /src/target/release/portlink /usr/local/bin/portlink

USER portlink
WORKDIR /var/lib/portlink

EXPOSE 7000 7001

ENTRYPOINT ["/usr/local/bin/portlink"]
CMD ["server", "--config", "/etc/portlink/server.toml"]
