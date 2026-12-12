# syntax=docker/dockerfile:1.6
# Minimal Rust-only AWS Nitro Enclave image for Untethered Router (no Python or Node.js runtime).
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS nsm
WORKDIR /nsm
ADD --checksum=sha256:7f568012946c4f93eebd35a37541c6f8b9d2d4216792726a2b1d7b201d30a7ad https://codeload.github.com/aws/aws-nitro-enclaves-nsm-api/tar.gz/refs/tags/v0.5.2 /tmp/nsm.tar.gz
COPY offchain/provider.nsm.lock ./Cargo.lock
RUN tar -xzf /tmp/nsm.tar.gz --strip-components=1 && cargo build --locked --package nsm-lib --release

FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS router
WORKDIR /router
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY programs/ programs/
COPY offchain/tee-nitro-root.pem offchain/tee-nitro-root.pem
RUN RUSTFLAGS='--cfg curve25519_dalek_backend="serial"' cargo build --locked --release -p untethered-router -p untethered-nitro

FROM debian:bookworm-slim@sha256:98f4b71de414932439ac6ac690d7060df1f27161073c5036a7553723881bffbe
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      socat \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /router/config \
    && chown 1000:1000 /router /router/config
WORKDIR /router
COPY --from=nsm /nsm/target/release/libnsm.so /usr/local/lib/libnsm.so
COPY --from=router /router/target/release/untethered-router /usr/local/bin/untethered-router
COPY --from=router /router/target/release/untethered-nitro /usr/local/bin/untethered-nitro
COPY --chmod=0555 deploy/rust/enclave-entrypoint.sh /usr/local/bin/enclave-entrypoint.sh
RUN ldconfig
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/enclave-entrypoint.sh"]
