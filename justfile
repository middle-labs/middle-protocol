# Task runner for contributors and CI. Run `just` to list the recipes.
set shell := ["bash", "-cuo", "pipefail"]

# Enable the git hooks, then install the Node and Python dependencies.
install:
    git config core.hooksPath .githooks
    npm ci
    python3 -m venv .venv
    .venv/bin/python -m pip install -r offchain/provider.requirements.txt

# Build the SBF program and its IDL, test-only CPI proxy fixture, native Rust crates, and TS workspace.
build:
    NO_DNA=1 anchor build --ignore-keys 2>&1 | tee /tmp/middle-sbf-build.log
    ! grep -i "overflows the maximum allowed frame" /tmp/middle-sbf-build.log
    just build-test-proxy
    cargo build --locked -p untethered-nitro -p untethered-router
    node packages/transport/scripts/build-native.mjs
    npm run build

# Build the test-only Pinocchio CPI proxy used by LiteSVM governance tests (never deployed).
build-test-proxy:
    cargo build-sbf --manifest-path crates/test-multisig-proxy/Cargo.toml --sbf-out-dir target/deploy --tools-version v1.58 -- --locked

# Build the SBF binary inside the pinned deterministic Docker container and print its SHA-256 digest.
build-verifiable:
    docker build -f deploy/program/Dockerfile -t middle-program-verifiable .
    docker run --rm middle-program-verifiable

# Reformat the Rust code.
fmt:
    cargo fmt --all

# Fail on a formatting difference, a lint warning or a type error.
check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    npm run build

# Run every test suite. Run `just build` once before.
test: unit-test integration-test

# The offchain suites and the unit tests of the program and Rust crates.
unit-test:
    npm run test:legacy
    npm run test:rest
    npm run test:verify
    .venv/bin/python -m unittest discover -s offchain -p '*test.py'
    cargo test --locked -p inference-marketplace --lib
    cargo test --locked -p untethered-protocol -p untethered-nitro -p untethered-router

# Cross-runtime payments and LiteSVM suites use the IDL, router and SBFs from `just build`.
integration-test:
    node --test scripts/pq-integration.test.mjs
    cargo test --locked -p inference-marketplace --tests

# Print per-instruction compute unit benchmarks via LiteSVM.
benchmark-cu:
    cargo test --locked -p inference-marketplace --test stats compute_units -- --nocapture

# Build the program and write target/idl/inference_marketplace.json.
generate-idl:
    NO_DNA=1 anchor build --ignore-keys

# Run all Kani formal verification proofs for the Anchor program and protocol crate.
verify-formal:
    cargo kani -p inference-marketplace --output-format terse -j 4
    cargo kani -p untethered-protocol --output-format terse -j 4
