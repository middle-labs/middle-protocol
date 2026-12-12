# LiteSVM precompile backport

LiteSVM 0.18.4 requires Agave 4.3.x. Its Ed25519 precompile pins ed25519-dalek 1.0.1. This test-only patch takes the replacement verifier directly from [Anza Agave](https://github.com/anza-xyz/agave), preserving the 4.3.2 FeatureSet and precompile interfaces. Remove the patch when LiteSVM supports an Agave release using solana-ed25519.

The source is Apache-2.0 under the [repository license](../../LICENSE). Files are the library code before the upstream test modules, with an attribution line. lib.rs and both secp implementations come from 4.3.2. Only ed25519.rs comes from 5.0.0-alpha.2. Cargo.toml retains the 4.3.2 library dependencies with the Ed25519 substitution and publishing disabled. Upstream tests and benchmarks depend on the legacy verifier and are excluded. The workspace tests exercise the verifier through LiteSVM.

Crates.io archives and SHA-256 digests

- agave-precompiles 4.3.2  ed0ea00a3e8f2ebd1db44c011e208f6bcdee52f01b720e667b85a491779930c2
- agave-precompiles 5.0.0-alpha.2  9a8461c66e830cfe397e4480cfcd2c26c5463679b96d2f2317e167195ca66244
