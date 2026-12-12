use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{NamedGroup, SupportedCipherSuite};

/// Post-quantum TLS 1.3 cipher suites (256-bit AEAD only, CNSA 2.0 / Grover-resistant).
///
/// Drops 128-bit AES-128-GCM; prefers AES-256-GCM-SHA384 first, then ChaCha20-Poly1305.
pub static PQ_TLS13_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Strictly post-quantum key exchange groups (zero classical-only downgrade possible).
///
/// Prefers IETF hybrid `X25519MLKEM768` (defense-in-depth against both quantum and
/// classical lattice cryptanalysis), followed by CNSA 2.0 Category 5 `MLKEM1024`
/// and FIPS hybrid `SECP256R1MLKEM768`.
pub static PQ_ONLY_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::MLKEM1024,
    kx_group::SECP256R1MLKEM768,
];

/// Post-quantum preferred key exchange groups with CNSA 1.0 `SECP384R1` (P-384)
/// as the sole classical stopgap for external peers that have not rolled out ML-KEM.
///
/// Bare 256-bit elliptic curves (`X25519`, `SECP256R1`) are intentionally excluded
/// per the December 2026 NSA PQC advisory.
pub static PQ_PREFERRED_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::MLKEM1024,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1,
];

/// Returns true when `scheme` is approved for post-256-bit-ECC TLS 1.3 authentication
/// (ML-DSA or P-384/P-521/RSA-PSS-384+ stopgaps; excludes P-256 and Ed25519).
pub fn is_strong_tls13_sig_scheme(scheme: rustls::SignatureScheme) -> bool {
    matches!(
        scheme,
        rustls::SignatureScheme::ML_DSA_87
            | rustls::SignatureScheme::ML_DSA_65
            | rustls::SignatureScheme::ML_DSA_44
            | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
            | rustls::SignatureScheme::ECDSA_NISTP521_SHA512
            | rustls::SignatureScheme::RSA_PSS_SHA512
            | rustls::SignatureScheme::RSA_PSS_SHA384
    )
}

/// Returns true when `group` provides post-quantum ML-KEM key encapsulation.
pub fn is_post_quantum_kx_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::MLKEM1024
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
    )
}

/// Returns true when `ROUTER_TLS_REQUIRE_PQ` requests hard-failing non-PQ handshakes.
pub fn require_pq_from_env() -> bool {
    required_from_env("ROUTER_TLS_REQUIRE_PQ").unwrap_or(true)
}

/// Reject typos at startup. Library callers with boolean policies fail closed.
pub fn required_from_env(name: &str) -> Result<bool, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" => Ok(false),
            "1" | "true" | "yes" => Ok(true),
            _ => Err(format!("Invalid {name}")),
        },
        Err(_) => Err(format!("Invalid {name}")),
    }
}

/// Strict post-quantum TLS 1.3 `CryptoProvider` backed by `aws-lc-rs`.
///
/// Only ML-KEM key exchange groups and 256-bit TLS 1.3 AEAD suites are enabled;
/// classical-only peers are rejected at the TLS handshake.
pub fn pq_only_crypto_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.cipher_suites = PQ_TLS13_CIPHER_SUITES.to_vec();
    provider.kx_groups = PQ_ONLY_KX_GROUPS.to_vec();
    provider
}

/// Post-quantum preferred TLS 1.3 `CryptoProvider` backed by `aws-lc-rs`.
///
/// Always offers/prefers ML-KEM key exchange and 256-bit TLS 1.3 AEAD suites,
/// falling back to classical ECDHE only if a peer does not yet support ML-KEM.
pub fn pq_preferred_crypto_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.cipher_suites = PQ_TLS13_CIPHER_SUITES.to_vec();
    provider.kx_groups = PQ_PREFERRED_KX_GROUPS.to_vec();
    provider
}

/// Post-quantum preferred `CryptoProvider` retaining default cipher-suite compatibility
/// for third-party infrastructure endpoints (external Postgres, Solana RPCs).
pub fn pq_compat_crypto_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = PQ_PREFERRED_KX_GROUPS.to_vec();
    provider
}
