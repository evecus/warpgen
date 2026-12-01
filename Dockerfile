FROM rust:1.90-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p warpgen-bin

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/warpgen /usr/local/bin/warpgen
WORKDIR /app
ENV WARPGEN_DB=sqlite:///app/data/warpgen.db \
    WARPGEN_BIND=0.0.0.0:8080 \
    WARPGEN_SECURE_COOKIE=true
EXPOSE 8080
CMD ["warpgen"]
