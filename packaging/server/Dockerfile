# syntax=docker/dockerfile:1.7

# Multi-stage hardened container build for `ket-server`.
# Build from the repository root:
#   docker build -f packaging/server/Dockerfile -t ket-server:local .

FROM rust:1.101-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY plugins ./plugins

RUN mkdir -p /var/lib/ket-server && cargo build --release --locked -p ket-server \
    && strip target/release/ket-server

ADD --checksum=sha256:90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem /rds.pem
RUN install -D -m 0444 /rds.pem /etc/ket/rds.pem

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="ket-server" \
      org.opencontainers.image.description="Hosted multi-tenant Ket server, OIDC/SSO short-lived CA, and observability hub" \
      org.opencontainers.image.source="https://github.com/salaryman-inc/ket"

COPY --from=builder /src/target/release/ket-server /usr/local/bin/ket-server

COPY --from=builder /etc/ket/ /etc/ket/
COPY --from=builder --chown=65532:65532 /var/lib/ket-server /var/lib/ket-server
USER nonroot:nonroot
VOLUME ["/var/lib/ket-server"]
EXPOSE 4180

ENTRYPOINT ["/usr/local/bin/ket-server"]
CMD ["--data-dir", "/var/lib/ket-server", "--listen", "0.0.0.0:4180"]
