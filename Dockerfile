FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY migration ./migration
COPY src ./src
COPY config ./config

RUN cargo build --release --bin telemetry_gateway-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/telemetry_gateway-cli /usr/local/bin/telemetry_gateway
COPY config ./config

ENV LOCO_ENV=production
ENV PORT=5150
ENV BINDING=0.0.0.0
ENV TCP_BIND=0.0.0.0:9000

EXPOSE 5150 9000

ENTRYPOINT ["/usr/local/bin/telemetry_gateway"]
CMD ["start"]
