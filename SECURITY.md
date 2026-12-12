# Security Policy

Report a security vulnerability privately. Do not open a public issue, discussion, or pull request for an unpatched vulnerability.

## How to Report

1. Email **GuiBibeau@gmail.com** with the subject prefix `middle-protocol security`.
2. Use Solana devnet or local LiteSVM for any proof of concept. Do not test against live production services or other users' accounts.

Include in your report:

- The affected component and version/commit (e.g. `programs/inference_marketplace`, `crates/untethered-nitro`, `crates/untethered-router`, `packages/*`, `apps/api`, `apps/verify`, `offchain/pq-guard.mjs`).
- Minimal reproduction steps or proof of concept.
- Expected security impact (fund loss, governance bypass, attestation forgery, prompt/data exposure, or denial of service).
- Suggested remediation if you have one.

## Response Timeline

| Step | Target |
| --- | --- |
| Acknowledgment | Within 48 hours |
| Severity assessment | Within 5 business days |
| Remediation plan | Within 10 business days |
| Coordinated disclosure | Mutually agreed timeline |

## Scope & Trust Assumptions

- **In scope:** Everything in `middle-labs/middle-protocol` — the `inference_marketplace` Solana program (`6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP` on devnet), `PqGuard` WOTS+/XMSS verifier, Rust crates (`untethered-protocol`, `untethered-nitro`, `untethered-router`, `untethered-transport-napi`), TypeScript SDKs, REST API, standalone `/verify` receipt verifier, and reproducible container definitions (`deploy/zdr`, `deploy/rust`, `deploy/program`).
- **Program upgrade authority:** `inference_marketplace` uses the Solana BPF upgradeable loader. `propose_admin` + `accept_admin` transfers runtime marketplace governance only and does not move the BPF loader upgrade authority. Production deployments should hold upgrade authority behind an audited multisig or make the program immutable (`--final`) after audit sign-off.
- **Post-quantum assumptions:** `PqGuard` adds a protocol-specific SHA-256 WOTS+ and Merkle proof to guarded actions independent of Ed25519 once `init_pq_guard` irreversibly flips `Config.pq_guard_enabled = true`. Emergency Guardian `set_paused(true)` and circuit-breaker tightening intentionally remain fast-path operations so incidents can be halted without delay.
- **Out of scope:** Third-party infrastructure or cloud providers (AWS, Solana validators/RPCs, external inference APIs) unless a flaw in this repository enables exploitation.

See [post-quantum readiness](docs/post-quantum.md) for the scope of strict mode, remaining classical dependencies and one-time key handling.
