pub mod attestation;
pub mod cbor;
pub mod client;
pub mod enclave;
pub mod framing;
pub mod pq;

pub use attestation::{
    decode_pcr, deployment_binding, official_root_der, verify_bound_evidence, AttestationEvidence,
    DeploymentContext, NitroError, PcrExpectations, AWS_NITRO_ROOT_SHA256,
};
pub use client::{
    attested_http_over_stream, attested_http_over_stream_with_evidence, attested_http_request,
    attested_http_request_with_evidence, attested_http_request_with_root,
    attested_http_request_with_root_and_evidence, probe_attested_endpoint,
    probe_attested_endpoint_with_root, AttestedEndpointConfig, AttestedHttpExchange,
    AttestedHttpRequest, AttestedHttpResponse,
};
pub use enclave::{
    generate_ephemeral_session_tls, serve_tcp_enclave, serve_verified_http_stream,
    AttestationProvider, EphemeralTlsSession, InProcessHttpHandler,
};
#[cfg(target_os = "linux")]
pub use enclave::{serve_vsock_enclave, LibNsmProvider};
pub use pq::{
    is_post_quantum_kx_group, is_strong_tls13_sig_scheme, pq_compat_crypto_provider,
    pq_only_crypto_provider, pq_preferred_crypto_provider, require_pq_from_env, PQ_ONLY_KX_GROUPS,
    PQ_PREFERRED_KX_GROUPS, PQ_TLS13_CIPHER_SUITES,
};
