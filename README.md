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

Middle implements defense-in-depth post-quantum security aligned with the December 2026 CNSA 2.0 / NIST FIPS 203 & 204 timeline:

1. **Transport Confidentiality (FIPS 203):** All internal and edge TLS 1.3 connections via `untethered-router` and `untethered-nitro` negotiate `X25519MLKEM768` / `MLKEM1024` (`TLS_AES_256_GCM_SHA384`) with bare 256-bit ECC key exchange (`X25519`, `P-256`) removed and strict fail-closed PQ enforcement (`ROUTER_TLS_REQUIRE_PQ=true`).
2. **Off-Chain Payment Integrity (FIPS 204):** `SpendIntent` and `Voucher` payloads support NIST FIPS 204 `ML-DSA-87` co-signatures cryptographically bound to immutable on-chain `Channel.channel_id = SHA-256("UNTETHERED_PQ_CHANNEL_V1\0" || ml_dsa_87_pk || salt_32)`.
3. **On-Chain Governance Defense (RFC 8391 SHA-256 WOTS+/XMSS):** `PqGuard` (`programs/inference_marketplace/src/pq_guard.rs`) enforces 256-bit SHA-256 WOTS+ / height-10 Merkle-tree approvals (`1,024` one-time keys, irreversible `Config.pq_guard_enabled` flag, chunked upload with 100% rent refund, ~123k CU on SBF) so privileged governance actions cannot execute even under total Ed25519 key compromise.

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
