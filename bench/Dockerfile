FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release --workspace

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    ca-certificates \
    python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/ddil-keygen /usr/local/bin/
COPY --from=builder /src/target/release/field-node /usr/local/bin/
COPY --from=builder /src/target/release/command-center /usr/local/bin/
COPY --from=builder /src/target/release/ddil-impair /usr/local/bin/
COPY bench/netem/apply_profile.sh /usr/local/bin/apply_profile.sh
RUN chmod +x /usr/local/bin/apply_profile.sh

WORKDIR /app
ENTRYPOINT ["/bin/bash"]
