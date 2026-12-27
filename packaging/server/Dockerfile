# syntax=docker/dockerfile:1.7

# Multi-stage hardened container build for `ket-server`.
# Build from the repository root:
#   docker build -f packaging/server/Dockerfile -t ket-server:local .

FROM rust:1.101-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p ket-server \
    && strip target/release/ket-server

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="ket-server" \
      org.opencontainers.image.description="Hosted multi-tenant Ket server, OIDC/SSO short-lived CA, and observability hub" \
      org.opencontainers.image.source="https://github.com/salaryman-inc/ket"

COPY --from=builder /src/target/release/ket-server /usr/local/bin/ket-server

USER nonroot:nonroot
VOLUME ["/var/lib/ket-server"]
EXPOSE 4180

ENTRYPOINT ["/usr/local/bin/ket-server"]
CMD ["--data-dir", "/var/lib/ket-server", "--listen", "0.0.0.0:4180"]
