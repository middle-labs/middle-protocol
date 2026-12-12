# Middle Protocol

Open-source protocol, verifiable smart contracts, post-quantum cryptographic transport, reproducible container images, and client-side receipt verifier for **Middle** (`middlelabs.ai`).

Every trust-critical component that users, auditors, and third parties need to independently verify Middle's security and privacy guarantees lives in this Apache-2.0 repository.

## What Is In This Repository

| Directory | Purpose |
| --- | --- |
| `programs/inference_marketplace/` | Solana Anchor 2.0 on-chain marketplace, settlement escrow, curator/label registry, `PqGuard` on-chain 256-bit SHA-256 WOTS+/XMSS post-quantum governance guard, Kani formal verification proofs, and LiteSVM SBF tests. |
| `crates/untethered-protocol/` | Shared Rust protocol core: RouteManifest v3 hashing, `TrustReceipt v1` R1/R2 hygiene, Ed25519 + NIST FIPS 204 `ML-DSA-87` PQ channel IDs & voucher verification, and Borsh account decoders. |
| `crates/untethered-nitro/` | AWS Nitro Enclave COSE/CBOR attestation verifier and attested TLS 1.3 (`aws-lc-rs` + `X25519MLKEM768` / `MLKEM1024`) transport. |
| `crates/untethered-router/` | Rust router binary: `ingress` (ML-KEM TLS 1.3 reverse proxy), `buyer` / `bridge` (with ML-DSA-87 co-signed vouchers), `provider`, and `attest` commands. |
| `crates/untethered-transport-napi/` | Node.js N-API native binding for the Rust attested transport. |
| `packages/` | TypeScript SDKs (`@untethered/protocol`, `@untethered/transport`, `@untethered/openai`, `@untethered/anthropic`, `@untethered/client`). |
| `apps/api/` | Open-source REST gateway and buyer bridge server. |
| `apps/verify/` | Standalone, cookie-free, zero-network client-side `TrustReceipt v1` and SHA-256 policy/quote verifier. |
| `deploy/zdr/` | Reproducible Zero-Data-Retention container image and automated verification harness (`check.sh`). |
| `deploy/rust/` | Reproducible Rust router/enclave image with OpenSSL 3.5 PQ TLS policy. |
| `deploy/program/` | Deterministic verifiable Solana SBF program build container. |
| `offchain/` | Protocol CLI, Rings shielded-payment integration, Squads v4 multisig builders, and offline `pq-guard.mjs` XMSS-SHA2_10_256 signer. |
| `fixtures/` | Shared cross-language conformance vectors (Rust, TypeScript, Solana SBF). |
| `docs/` | Governance & upgrade model, REST architecture, and Tinfoil ZDR specification. |

## Post-Quantum Cryptographic Hardening

Middle supports a staged migration. See the [operator guide](docs/post-quantum.md) for enforcement settings, channel rotation, compatibility and verification.

- **TLS 1.3** can require ML-KEM on controlled inference links. Key exchange and certificate authentication are separate choices.
- **Payments** can require Ed25519 and ML-DSA-87 together off chain. The V2 channel commitment binds the ML-DSA key to a cluster and a salt. Solana settlement still checks Ed25519.
- **Governance** can require an additional hash-based approval for guarded instructions. The offline signer reserves each one-time key before releasing its proof. Enabling the guard is irreversible.

## Quick Verification

```bash
# Rust crates & unit tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p untethered-protocol -p untethered-nitro -p untethered-router

# TypeScript workspace, offchain protocol & standalone receipt verifier tests
npm ci
npm test

# Verifiable Solana SBF build & SHA-256 checksum
just build-verifiable

# Zero-Data-Retention container verification
docker build --platform linux/amd64 -f deploy/zdr/Dockerfile -t middle-zdr:local .
bash deploy/zdr/check.sh middle-zdr:local
```

## License

Apache-2.0. See [LICENSE](LICENSE).
