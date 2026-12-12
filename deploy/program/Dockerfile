# Deterministic SBF build image for `inference_marketplace` (SDLC §3.2.3, §3.3, §3.5).
# Pins exact Rust (1.98.1), Solana CLI (4.0.3), and Anchor (2.0.0-rc.4) toolchains so
# multisig signers and auditors can reproduce identical `.so` SHA-256 digests from a git tag.
FROM debian:bookworm-slim@sha256:98f4b71de414932439ac6ac690d7060df1f27161073c5036a7553723881bffbe

ARG RUST_VERSION=1.98.1
ARG SOLANA_VERSION=4.0.3
ARG ANCHOR_VERSION=2.0.0-rc.4
ARG SOURCE_DATE_EPOCH=1700000000

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    NO_DNA=1 \
    PATH="/usr/local/cargo/bin:/root/.local/share/solana/install/active_release/bin:/root/.avm/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      git \
      libssl-dev \
      libudev-dev \
      pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Pinned Rust toolchain (rust-toolchain.toml)
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}"

# Pinned Agave / Solana CLI (Anchor.toml)
RUN sh -c "$(curl -sSfL https://release.anza.xyz/v${SOLANA_VERSION}/install)"

# Pinned Anchor CLI via AVM (Anchor.toml)
RUN cargo install --git https://github.com/solana-foundation/anchor avm --locked --force \
    && avm install "${ANCHOR_VERSION}" \
    && avm use "${ANCHOR_VERSION}"

WORKDIR /workspace
COPY Anchor.toml Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY programs/inference_marketplace programs/inference_marketplace
COPY crates/agave-precompiles crates/agave-precompiles
COPY crates/test-multisig-proxy crates/test-multisig-proxy
COPY crates/untethered-protocol crates/untethered-protocol
COPY crates/untethered-nitro crates/untethered-nitro
COPY crates/untethered-transport-napi crates/untethered-transport-napi
COPY crates/untethered-router crates/untethered-router

# Build SBF release binary with locked deps and fail on any SBF stack-frame overflow warning.
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN anchor build --ignore-keys --no-idl -- --locked 2>&1 | tee /tmp/sbf.log \
    && ! grep -i "overflows the maximum allowed frame" /tmp/sbf.log \
    && sha256sum target/deploy/inference_marketplace.so > target/deploy/inference_marketplace.so.sha256

CMD ["cat", "target/deploy/inference_marketplace.so.sha256"]
