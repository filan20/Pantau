FROM rust:1.88-slim AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY pantau ./pantau

RUN cargo build --release --bin pantau

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/pantau /usr/local/bin/pantau
COPY rules ./rules
COPY assets.example.yaml ./assets.yaml
COPY threat_intel.example.txt ./threat_intel.txt
COPY testdata ./testdata

EXPOSE 1514/udp 1514/tcp 8080/tcp

ENTRYPOINT ["pantau"]
CMD ["run"]
