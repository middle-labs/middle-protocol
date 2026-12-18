use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL};
use base64::Engine;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use untethered_nitro::client::{
    attested_http_request_with_evidence, AttestedEndpointConfig, AttestedHttpRequest,
};
use untethered_nitro::AttestationEvidence;
use untethered_protocol::manifest::normalize_https_origin;
use untethered_protocol::receipt::{
    bucket_timestamp_5m, validate_trust_receipt_v1, TrustCertification, TrustPayment,
    TrustPaymentMode, TrustPrivacy, TrustReceiptV1, TrustRegistry, TrustRetention,
    R2_FORBIDDEN_TERMS, TRUST_RECEIPT_HEADER, TRUST_RECEIPT_SCHEMA_V1,
    TRUST_RECEIPT_TEE_QUOTE_HEADER,
};
use untethered_protocol::{
    charge_for, check_channel, check_labels, decode_manifest, decode_quote, encode_voucher_message,
    hash_manifest, intent_bytes, parse_label_policy, parse_solana_address, parse_u64_decimal,
    sign_ed25519, validate_proximus_tee_policy, verify_proximus_tee_receipt, LabelCheckVerdict,
    PrivacyPolicy, ProximusTeeAttestationResponse, ProximusTeeCpu, ProximusTeePolicy,
    RouteManifest, SignedIntent, SpendIntent, VerifiedProximusTeeReceipt, Voucher,
    CUMULATIVE_HEADER, PAID_PATHS, ROUTER_RELEASE_PATH, ROUTER_START_PATH, ROUTER_STREAM_PATH,
};
use url::Url;
use uuid::Uuid;
use x509_parser::prelude::FromDer;
use zeroize::{Zeroize, Zeroizing};

use crate::chain::{
    active_certifications_from_view, read_program_id_from_idl, unix_now_ms, unix_now_secs,
    ChainError, SolanaRpcClient, TrustGate, TrustReader,
};
use crate::payment_http::{matches_token, validate_secret_token};
use crate::service::ChannelBody;

const RECONCILE: &str = "Reconcile before retrying";
const MAX_BRIDGE_BODY: usize = 8 * 1024 * 1024;
const MAX_ZDE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const SPEND_INTENT_PREFIX: &[u8] = b"[\"UNTETHERED_ROUTER_SPEND_INTENT_V2\",";

pub trait BuyerWallet: Send + Sync {
    fn sign_intent(&self, message: &[u8]) -> Result<[u8; 64], String>;
    fn sign_voucher(&self, cumulative_units: u64) -> Result<[u8; 64], String>;

    fn pq_channel_metadata(&self) -> Option<(String, String)> {
        None
    }

    fn sign_intent_pq(&self, _message: &[u8]) -> Result<Option<String>, String> {
        Ok(None)
    }

    fn sign_voucher_pq(&self, _cumulative_units: u64) -> Result<Option<String>, String> {
        Ok(None)
    }
}

pub struct KeypairWallet {
    secret: [u8; 32],
    chain_genesis: [u8; 32],
    program_id: [u8; 32],
    channel_id_key: [u8; 32],
    incarnation: [u8; 32],
    settled: u64,
    deposit: Arc<AtomicU64>,
    pq_signer: Option<crate::pq_voucher::PqVoucherSigner>,
}

impl Drop for KeypairWallet {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl KeypairWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn from_keypair_file(
        path: &str,
        expected_buyer: &[u8; 32],
        chain_genesis: [u8; 32],
        program_id: [u8; 32],
        channel_id_key: [u8; 32],
        incarnation: [u8; 32],
        settled: u64,
        deposit: u64,
    ) -> Result<Self, ChainError> {
        if chain_genesis == [0u8; 32] {
            return Err(ChainError::Invalid(
                "Chain genesis hash must be non-zero".into(),
            ));
        }
        let meta = std::fs::metadata(path)
            .map_err(|_| ChainError::Invalid("Failed to inspect buyer keypair".into()))?;
        if !meta.is_file() || meta.len() > 4096 {
            return Err(ChainError::Invalid("Invalid buyer keypair file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(ChainError::Invalid(
                    "Buyer keypair file permissions are too open (expected 0600)".into(),
                ));
            }
        }
        let raw_text = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|_| ChainError::Invalid("Failed to read buyer keypair".into()))?,
        );
        let values: Zeroizing<Vec<u8>> = Zeroizing::new(
            serde_json::from_str(&raw_text)
                .map_err(|_| ChainError::Invalid("Invalid buyer keypair".into()))?,
        );
        if values.len() != 64 {
            return Err(ChainError::Invalid("Invalid buyer keypair".into()));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&values[..32]);

        let signing = SigningKey::from_bytes(&secret);
        let pubkey = signing.verifying_key().to_bytes();
        if &pubkey != expected_buyer {
            secret.zeroize();
            return Err(ChainError::Invalid(
                "Wallet does not own the channel".into(),
            ));
        }
        let pq_signer = match (
            std::env::var("ROUTER_PQ_VOUCHER_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            std::env::var("ROUTER_PQ_VOUCHER_SALT")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        ) {
            (Some(key_path), Some(salt_hex)) => {
                let signer = crate::pq_voucher::PqVoucherSigner::from_pem_file_and_salt_hex(
                    chain_genesis,
                    key_path.trim(),
                    salt_hex.trim(),
                )
                .map_err(ChainError::Invalid)?;
                if signer.channel_id() != incarnation {
                    secret.zeroize();
                    return Err(ChainError::Invalid(
                        "ROUTER_PQ_VOUCHER_KEY does not match on-chain Channel.channel_id".into(),
                    ));
                }
                Some(signer)
            }
            (None, None) if !crate::pq_voucher::require_pq_vouchers_from_env() => None,
            _ => {
                secret.zeroize();
                return Err(ChainError::Invalid(
                    "Set both ROUTER_PQ_VOUCHER_KEY and ROUTER_PQ_VOUCHER_SALT together".into(),
                ));
            }
        };
        Ok(Self {
            secret: *secret,
            chain_genesis,
            program_id,
            channel_id_key,
            incarnation,
            settled,
            deposit: Arc::new(AtomicU64::new(deposit)),
            pq_signer,
        })
    }

    pub fn deposit_handle(&self) -> Arc<AtomicU64> {
        self.deposit.clone()
    }

    pub fn with_pq_signer(
        mut self,
        signer: crate::pq_voucher::PqVoucherSigner,
    ) -> Result<Self, String> {
        if signer.channel_id() != self.incarnation {
            return Err("PQ voucher signer does not match Channel.channel_id".into());
        }
        self.pq_signer = Some(signer);
        Ok(self)
    }
}

impl BuyerWallet for KeypairWallet {
    fn sign_intent(&self, message: &[u8]) -> Result<[u8; 64], String> {
        if !message.starts_with(SPEND_INTENT_PREFIX) {
            return Err("Refused to sign non-spend-intent payload".into());
        }
        Ok(sign_ed25519(&self.secret, message))
    }

    fn sign_voucher(&self, cumulative_units: u64) -> Result<[u8; 64], String> {
        let deposit = self.deposit.load(Ordering::Acquire);
        if cumulative_units <= self.settled || cumulative_units > deposit {
            return Err("Voucher exceeds channel funds".into());
        }
        let msg = encode_voucher_message(
            &self.chain_genesis,
            &self.program_id,
            &self.channel_id_key,
            &self.incarnation,
            cumulative_units,
        );
        Ok(sign_ed25519(&self.secret, &msg))
    }

    fn pq_channel_metadata(&self) -> Option<(String, String)> {
        self.pq_signer
            .as_ref()
            .map(|s| (s.public_key_b64().to_string(), s.salt_hex().to_string()))
    }

    fn sign_intent_pq(&self, message: &[u8]) -> Result<Option<String>, String> {
        if !message.starts_with(SPEND_INTENT_PREFIX) {
            return Err("Refused to sign non-spend-intent payload".into());
        }
        match &self.pq_signer {
            Some(signer) => signer.sign_base64(message).map(Some),
            None => Ok(None),
        }
    }

    fn sign_voucher_pq(&self, cumulative_units: u64) -> Result<Option<String>, String> {
        let deposit = self.deposit.load(Ordering::Acquire);
        if cumulative_units <= self.settled || cumulative_units > deposit {
            return Err("Voucher exceeds channel funds".into());
        }
        let Some(signer) = &self.pq_signer else {
            return Ok(None);
        };
        let msg = encode_voucher_message(
            &self.chain_genesis,
            &self.program_id,
            &self.channel_id_key,
            &self.incarnation,
            cumulative_units,
        );
        signer.sign_base64(&msg).map(Some)
    }
}

#[derive(Debug, Clone)]
pub enum TransportAttestation {
    Nitro(AttestationEvidence),
    Proximus(VerifiedProximusTeeReceipt),
    Zde { tls_peer_key_sha256: Option<String> },
}

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub attestation: Option<TransportAttestation>,
    pub verified_trust_receipt: Option<String>,
    pub verified_tee_quote: Option<String>,
}

impl UpstreamResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse_receipt_payment_mode(raw: Option<&str>) -> Result<TrustPaymentMode, String> {
    match raw {
        None => Ok(TrustPaymentMode::DirectChannel),
        Some("direct-channel") => Ok(TrustPaymentMode::DirectChannel),
        Some("ephemeral-rings-channel") => Ok(TrustPaymentMode::EphemeralRingsChannel),
        Some("hosted-credit") => Ok(TrustPaymentMode::HostedCredit),
        Some(_) => Err(
            "Invalid ROUTER_PAYMENT_MODE (expected direct-channel, ephemeral-rings-channel, or hosted-credit)"
                .into(),
        ),
    }
}

pub fn validate_receipt_network(raw: Option<&str>) -> Result<String, String> {
    let network = match raw {
        None => return Ok("devnet".into()),
        Some(v) => v.trim(),
    };
    let bytes = network.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("Invalid ROUTER_NETWORK".into());
    }
    let lower = network.to_ascii_lowercase();
    if R2_FORBIDDEN_TERMS.iter().any(|term| lower.contains(term)) {
        return Err("ROUTER_NETWORK must use a neutral network identifier".into());
    }
    Ok(network.to_string())
}

pub fn validate_zdr_canary_digest(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw_val) = raw else {
        return Ok(None);
    };
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return Err("Invalid ROUTER_ZDR_CANARY_DIGEST".into());
    }
    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || hex_part.bytes().all(|b| b == b'0')
    {
        return Err("Invalid ROUTER_ZDR_CANARY_DIGEST".into());
    }
    Ok(Some(trimmed.to_string()))
}

pub struct ReceiptLogWriter {
    file: Mutex<File>,
}

impl ReceiptLogWriter {
    pub fn open(path: &str) -> Result<Self, String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err("Invalid ROUTER_RECEIPT_LOG path".into());
        }
        if let Ok(meta) = std::fs::symlink_metadata(trimmed) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("ROUTER_RECEIPT_LOG must be a regular file, not a symlink".into());
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let file = opts
            .open(trimmed)
            .map_err(|_| "Failed to open ROUTER_RECEIPT_LOG".to_string())?;
        #[cfg(unix)]
        {
            let meta = file
                .metadata()
                .map_err(|_| "Failed to inspect ROUTER_RECEIPT_LOG".to_string())?;
            if !meta.file_type().is_file() {
                return Err("ROUTER_RECEIPT_LOG must be a regular file".into());
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| {
                    "Failed to enforce 0600 permissions on ROUTER_RECEIPT_LOG".to_string()
                })?;
        }
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn append_line(&self, line: &str) {
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if writeln!(guard, "{line}").is_err() || guard.flush().is_err() {
            eprintln!("Warning: failed to write trust receipt log entry");
        }
    }
}

pub struct UpstreamStreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub chunks: mpsc::Receiver<Result<Bytes, String>>,
    pub attestation: Option<TransportAttestation>,
}

impl UpstreamStreamResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub trait BuyerTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>;

    fn send_stream<'a>(
        &'a self,
        _method: &'a str,
        _path: &'a str,
        _headers: Vec<(String, String)>,
        _body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamStreamResponse, String>> + Send + 'a>> {
        Box::pin(async { Err("streaming_unsupported".into()) })
    }
}

/// Native in-process AWS Nitro attested TLS 1.3 transport (zero Python, zero subprocesses).
pub struct NitroBuyerTransport {
    config: AttestedEndpointConfig,
}

impl NitroBuyerTransport {
    pub fn new(config: AttestedEndpointConfig) -> Self {
        Self { config }
    }
}

impl BuyerTransport for NitroBuyerTransport {
    fn send<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>> {
        let method = method.to_string();
        let path = path.to_string();
        Box::pin(async move {
            let exchange = attested_http_request_with_evidence(
                &self.config,
                &AttestedHttpRequest {
                    method,
                    path,
                    headers,
                    body,
                },
            )
            .await
            .map_err(|_| "Attested HTTPS transport failed".to_string())?;
            Ok(UpstreamResponse {
                status: exchange.response.status,
                headers: exchange.response.headers,
                body: exchange.response.body,
                attestation: Some(TransportAttestation::Nitro(exchange.evidence)),
                verified_trust_receipt: None,
                verified_tee_quote: None,
            })
        })
    }
}

/// Direct WebPKI HTTPS transport for declared ZDE providers (no redirects, TLS 1.3 minimum).
pub struct ZdeBuyerTransport {
    endpoint: Url,
    http: reqwest::Client,
    last_tls_peer_key_sha256: Arc<Mutex<Option<String>>>,
}

#[derive(Debug)]
struct CaptureSpkiVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    last_spki_sha256: Arc<Mutex<Option<String>>>,
}

impl rustls::client::danger::ServerCertVerifier for CaptureSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        let spki_sha256 = hex::encode(Sha256::digest(parsed.public_key().raw));
        let mut guard = self
            .last_spki_sha256
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(spki_sha256);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 is required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ExtraCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    pinned: Vec<Vec<u8>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for ExtraCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self
            .pinned
            .iter()
            .any(|p| p.as_slice() == end_entity.as_ref())
        {
            // Even for an explicitly pinned self-signed devnet leaf cert, enforce strict
            // validity period and SAN/hostname matching before accepting.
            let (_, parsed) =
                x509_parser::certificate::X509Certificate::from_der(end_entity.as_ref()).map_err(
                    |_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
                )?;
            let now_secs = now.as_secs() as i64;
            if now_secs < parsed.validity().not_before.timestamp() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidYet,
                ));
            }
            if now_secs > parsed.validity().not_after.timestamp() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired,
                ));
            }
            let ee = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            ee.verify_is_valid_for_subject_name(server_name)
                .map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
                })?;
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 is required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ProximusPinnedSpkiVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_spki_sha256: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for ProximusPinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        let actual: [u8; 32] = Sha256::digest(parsed.public_key().raw).into();
        if !bool::from(actual.ct_eq(&self.expected_spki_sha256)) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 is required".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

const MAX_PROXIMUS_ATTESTATION_BYTES: usize = 2 * 1024 * 1024;
const PROXIMUS_ATTESTATION_REFRESH_MARGIN_MS: u64 = 5_000;

/// Direct SPKI-pinned TLS 1.3 transport for enrolled Proximus confidential GPU assignments.
/// Challenges `POST /v1/compute/assignments/{id}/attestation` with a fresh 32-byte buyer nonce,
/// verifies the `proximus-tee-v1` receipt offline before sending any prompt or voucher, and pins
/// `tls_spki_sha256` on every direct TLS 1.3 connection to the attested guest hostname.
pub struct ProximusAttestedBuyerTransport {
    endpoint: Url,
    attestation_url: Url,
    api_key: Zeroizing<String>,
    policy: ProximusTeePolicy,
    guest_http: reqwest::Client,
    control_http: reqwest::Client,
    cached_receipt: AsyncMutex<Option<VerifiedProximusTeeReceipt>>,
}

impl ProximusAttestedBuyerTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: &str,
        policy: ProximusTeePolicy,
        attestation_base_url: &str,
        api_key: String,
        extra_ca_cert_path: Option<&str>,
        allow_pinned_self_signed: bool,
        resolve_override: Option<std::net::SocketAddr>,
    ) -> Result<Self, String> {
        let api_key = Zeroizing::new(api_key);
        validate_proximus_tee_policy(&policy).map_err(|e| e.to_string())?;
        if api_key.is_empty() || !api_key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("PROXIMUS_API_KEY must be non-empty printable ASCII without spaces".into());
        }
        let normalized = normalize_https_origin(endpoint).map_err(|e| e.to_string())?;
        let parsed =
            Url::parse(&normalized).map_err(|_| "Invalid Proximus TEE endpoint".to_string())?;
        if parsed.host_str() != Some(policy.hostname.as_str()) {
            return Err("Manifest endpoint host must match pinned Proximus TEE hostname".into());
        }

        let mut base = Url::parse(attestation_base_url)
            .map_err(|_| "Invalid PROXIMUS_API_BASE_URL".to_string())?;
        let is_loopback = base.scheme() == "http"
            && matches!(
                base.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            );
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || (base.scheme() != "https" && !is_loopback)
        {
            return Err("PROXIMUS_API_BASE_URL requires https (or loopback http for tests)".into());
        }
        let trimmed = base.path().trim_end_matches('/');
        let base_prefix = if trimmed.is_empty() || trimmed == "/v1" {
            ""
        } else {
            return Err(
                "PROXIMUS_API_BASE_URL must be an origin (or /v1) without extra path".into(),
            );
        };
        base.set_path(&format!(
            "{base_prefix}/v1/compute/assignments/{}/attestation",
            policy.assignment_id
        ));

        let spki_bytes = hex::decode(&policy.tls_spki_sha256)
            .map_err(|_| "Invalid Proximus tls_spki_sha256".to_string())?;
        let expected_spki_sha256: [u8; 32] = spki_bytes
            .try_into()
            .map_err(|_| "Invalid Proximus tls_spki_sha256 length".to_string())?;

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut pinned = Vec::new();
        if let Some(ca_path) = extra_ca_cert_path {
            let pem = std::fs::read(ca_path)
                .map_err(|_| format!("Failed to read extra CA certificate at {ca_path}"))?;
            let mut cursor = std::io::Cursor::new(&pem);
            let extra_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
                rustls_pemfile::certs(&mut cursor)
                    .collect::<Result<_, _>>()
                    .map_err(|_| "Invalid extra CA certificate PEM".to_string())?;
            if extra_certs.is_empty() {
                return Err("Extra CA certificate file contains no certificates".into());
            }
            for cert in extra_certs {
                if allow_pinned_self_signed {
                    pinned.push(cert.as_ref().to_vec());
                    let _ = root_store.add(cert);
                } else {
                    root_store
                        .add(cert)
                        .map_err(|_| "Invalid CA certificate".to_string())?;
                }
            }
        }
        let provider = Arc::new(if untethered_nitro::require_pq_from_env() {
            untethered_nitro::pq_only_crypto_provider()
        } else {
            untethered_nitro::pq_preferred_crypto_provider()
        });
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            provider.clone(),
        )
        .build()
        .map_err(|e| e.to_string())?;
        let inner_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            if extra_ca_cert_path.is_some() && allow_pinned_self_signed {
                Arc::new(ExtraCertVerifier {
                    inner: webpki_verifier,
                    pinned,
                    provider: provider.clone(),
                })
            } else {
                webpki_verifier
            };
        let pinned_verifier = Arc::new(ProximusPinnedSpkiVerifier {
            inner: inner_verifier,
            provider: provider.clone(),
            expected_spki_sha256,
        });
        let guest_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(pinned_verifier)
            .with_no_client_auth();
        let mut guest_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .use_preconfigured_tls(guest_tls);
        if let Some(addr) = resolve_override {
            guest_builder = guest_builder.resolve(&policy.hostname, addr);
        }
        let guest_http = guest_builder.build().map_err(|e| e.to_string())?;

        let control_tls = crate::tls_pq::build_inference_client_tls_config()?;
        let control_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .use_preconfigured_tls(control_tls)
            .build()
            .map_err(|e| e.to_string())?;

        Ok(Self {
            endpoint: parsed,
            attestation_url: base,
            api_key,
            policy,
            guest_http,
            control_http,
            cached_receipt: AsyncMutex::new(None),
        })
    }

    async fn ensure_fresh_attestation(&self) -> Result<VerifiedProximusTeeReceipt, String> {
        let mut guard = self.cached_receipt.lock().await;
        let now_ms = unix_now_ms();
        if let Some(existing) = guard.as_ref() {
            if existing.valid_until_ms
                > now_ms.saturating_add(PROXIMUS_ATTESTATION_REFRESH_MARGIN_MS)
            {
                return Ok(existing.clone());
            }
        }
        *guard = None;

        let mut nonce_bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| "Failed to generate Proximus attestation nonce".to_string())?;
        let nonce_hex = hex::encode(nonce_bytes);
        let challenge_body = json!({
            "nonce": nonce_hex,
            "cpu": self.policy.cpu.as_str(),
            "image_digest": self.policy.image_digest,
            "manifest_sha256": self.policy.manifest_sha256,
        });

        let mut resp = self
            .control_http
            .post(self.attestation_url.clone())
            .header("authorization", format!("Bearer {}", self.api_key.as_str()))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .json(&challenge_body)
            .send()
            .await
            .map_err(|_| "Proximus TEE attestation request failed".to_string())?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err("Proximus TEE attestation rejected".into());
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| "Proximus TEE attestation stream failed".to_string())?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_PROXIMUS_ATTESTATION_BYTES {
                return Err("Proximus TEE attestation response exceeds size limit".into());
            }
            buf.extend_from_slice(&chunk);
        }
        let parsed: ProximusTeeAttestationResponse = serde_json::from_slice(&buf)
            .map_err(|_| "Invalid Proximus TEE attestation JSON".to_string())?;
        let data = parsed.into_data().map_err(|e| e.to_string())?;
        let verified = verify_proximus_tee_receipt(&data, &self.policy, &nonce_hex, unix_now_ms())
            .map_err(|e| e.to_string())?;
        *guard = Some(verified.clone());
        Ok(verified)
    }
}

impl BuyerTransport for ProximusAttestedBuyerTransport {
    fn send<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>> {
        let method = method.to_string();
        let path = path.to_string();
        Box::pin(async move {
            let attestation = self.ensure_fresh_attestation().await?;
            if !path.starts_with('/') || path.starts_with("//") {
                return Err("Request path must be origin-relative".into());
            }
            let target = self
                .endpoint
                .join(&path)
                .map_err(|_| "Invalid target path".to_string())?;
            if target.origin() != self.endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
            {
                return Err("Request is outside approved Proximus TEE endpoint".into());
            }
            let http_method =
                reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
            let mut req = self.guest_http.request(http_method, target);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if !body.is_empty() {
                req = req.body(body);
            }
            let mut resp = req.send().await.map_err(|e| e.without_url().to_string())?;
            if resp
                .content_length()
                .is_some_and(|n| n > MAX_ZDE_RESPONSE_BYTES as u64)
            {
                return Err("Upstream response exceeds maximum size".into());
            }
            let status = resp.status().as_u16();
            let mut out_headers = Vec::new();
            for (k, v) in resp.headers() {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "content-length" | "content-encoding" | "transfer-encoding"
                ) {
                    continue;
                }
                if let Ok(val) = v.to_str() {
                    out_headers.push((lower, val.to_string()));
                }
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| e.without_url().to_string())?
            {
                if bytes.len().saturating_add(chunk.len()) > MAX_ZDE_RESPONSE_BYTES {
                    return Err("Upstream response exceeds maximum size".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(UpstreamResponse {
                status,
                headers: out_headers,
                body: bytes,
                attestation: Some(TransportAttestation::Proximus(attestation)),
                verified_trust_receipt: None,
                verified_tee_quote: None,
            })
        })
    }

    fn send_stream<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamStreamResponse, String>> + Send + 'a>> {
        let method = method.to_string();
        let path = path.to_string();
        Box::pin(async move {
            let attestation = self.ensure_fresh_attestation().await?;
            if !path.starts_with('/') || path.starts_with("//") {
                return Err("Request path must be origin-relative".into());
            }
            let target = self
                .endpoint
                .join(&path)
                .map_err(|_| "Invalid target path".to_string())?;
            if target.origin() != self.endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
            {
                return Err("Request is outside approved Proximus TEE endpoint".into());
            }
            let http_method =
                reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
            let mut req = self.guest_http.request(http_method, target);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if !body.is_empty() {
                req = req.body(body);
            }
            let mut resp = req.send().await.map_err(|e| e.without_url().to_string())?;
            let status = resp.status().as_u16();
            let mut out_headers = Vec::new();
            for (k, v) in resp.headers() {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "content-length" | "content-encoding" | "transfer-encoding"
                ) {
                    continue;
                }
                if let Ok(val) = v.to_str() {
                    out_headers.push((lower, val.to_string()));
                }
            }
            let (tx, rx) = mpsc::channel::<Result<Bytes, String>>(64);
            tokio::spawn(async move {
                let mut total: usize = 0;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            total = total.saturating_add(chunk.len());
                            if total > MAX_ZDE_RESPONSE_BYTES {
                                let _ = tx
                                    .send(Err("Upstream stream exceeds maximum size".into()))
                                    .await;
                                break;
                            }
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tx.send(Err(e.without_url().to_string())).await;
                            break;
                        }
                    }
                }
            });
            Ok(UpstreamStreamResponse {
                status,
                headers: out_headers,
                chunks: rx,
                attestation: Some(TransportAttestation::Proximus(attestation)),
            })
        })
    }
}

impl ZdeBuyerTransport {
    pub fn new(
        endpoint: &str,
        extra_ca_cert_path: Option<&str>,
        allow_pinned_self_signed: bool,
    ) -> Result<Self, String> {
        let normalized = normalize_https_origin(endpoint).map_err(|e| e.to_string())?;
        let parsed = Url::parse(&normalized).map_err(|_| "Invalid ZDE endpoint".to_string())?;
        let last_tls_peer_key_sha256 = Arc::new(Mutex::new(None));
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut pinned = Vec::new();
        if let Some(ca_path) = extra_ca_cert_path {
            let pem = std::fs::read(ca_path)
                .map_err(|_| format!("Failed to read extra CA certificate at {ca_path}"))?;
            let mut cursor = std::io::Cursor::new(&pem);
            let extra_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
                rustls_pemfile::certs(&mut cursor)
                    .collect::<Result<_, _>>()
                    .map_err(|_| "Invalid extra CA certificate PEM".to_string())?;
            if extra_certs.is_empty() {
                return Err("Extra CA certificate file contains no certificates".into());
            }
            for cert in extra_certs {
                if allow_pinned_self_signed {
                    pinned.push(cert.as_ref().to_vec());
                    let _ = root_store.add(cert);
                } else {
                    root_store
                        .add(cert)
                        .map_err(|_| "Invalid CA certificate in NODE_EXTRA_CA_CERTS".to_string())?;
                }
            }
        }
        let provider = Arc::new(if untethered_nitro::require_pq_from_env() {
            untethered_nitro::pq_only_crypto_provider()
        } else {
            untethered_nitro::pq_preferred_crypto_provider()
        });
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            provider.clone(),
        )
        .build()
        .map_err(|e| e.to_string())?;
        let inner_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            if extra_ca_cert_path.is_some() && allow_pinned_self_signed {
                Arc::new(ExtraCertVerifier {
                    inner: webpki_verifier,
                    pinned,
                    provider: provider.clone(),
                })
            } else {
                webpki_verifier
            };
        let capture_verifier = Arc::new(CaptureSpkiVerifier {
            inner: inner_verifier,
            provider: provider.clone(),
            last_spki_sha256: last_tls_peer_key_sha256.clone(),
        });
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(capture_verifier)
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            endpoint: parsed,
            http,
            last_tls_peer_key_sha256,
        })
    }
}

impl BuyerTransport for ZdeBuyerTransport {
    fn send<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>> {
        let method = method.to_string();
        let path = path.to_string();
        Box::pin(async move {
            if !path.starts_with('/') || path.starts_with("//") {
                return Err("Request path must be origin-relative".into());
            }
            let target = self
                .endpoint
                .join(&path)
                .map_err(|_| "Invalid target path".to_string())?;
            if target.origin() != self.endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
            {
                return Err("Request is outside approved ZDE endpoint".into());
            }
            let http_method =
                reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
            let mut req = self.http.request(http_method, target);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if !body.is_empty() {
                req = req.body(body);
            }
            let mut resp = req.send().await.map_err(|e| e.without_url().to_string())?;
            if resp
                .content_length()
                .is_some_and(|n| n > MAX_ZDE_RESPONSE_BYTES as u64)
            {
                return Err("Upstream response exceeds maximum size".into());
            }
            let status = resp.status().as_u16();
            let mut out_headers = Vec::new();
            for (k, v) in resp.headers() {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "content-length" | "content-encoding" | "transfer-encoding"
                ) {
                    continue;
                }
                if let Ok(val) = v.to_str() {
                    out_headers.push((lower, val.to_string()));
                }
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| e.without_url().to_string())?
            {
                if bytes.len().saturating_add(chunk.len()) > MAX_ZDE_RESPONSE_BYTES {
                    return Err("Upstream response exceeds maximum size".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            let tls_peer_key_sha256 = self
                .last_tls_peer_key_sha256
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            Ok(UpstreamResponse {
                status,
                headers: out_headers,
                body: bytes,
                attestation: Some(TransportAttestation::Zde {
                    tls_peer_key_sha256,
                }),
                verified_trust_receipt: None,
                verified_tee_quote: None,
            })
        })
    }

    fn send_stream<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamStreamResponse, String>> + Send + 'a>> {
        let method = method.to_string();
        let path = path.to_string();
        Box::pin(async move {
            if !path.starts_with('/') || path.starts_with("//") {
                return Err("Request path must be origin-relative".into());
            }
            let target = self
                .endpoint
                .join(&path)
                .map_err(|_| "Invalid target path".to_string())?;
            if target.origin() != self.endpoint.origin()
                || !target.username().is_empty()
                || target.password().is_some()
            {
                return Err("Request is outside approved ZDE endpoint".into());
            }
            let http_method =
                reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
            let mut req = self.http.request(http_method, target);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            if !body.is_empty() {
                req = req.body(body);
            }
            let mut resp = req.send().await.map_err(|e| e.without_url().to_string())?;
            let status = resp.status().as_u16();
            let mut out_headers = Vec::new();
            for (k, v) in resp.headers() {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "content-length" | "content-encoding" | "transfer-encoding"
                ) {
                    continue;
                }
                if let Ok(val) = v.to_str() {
                    out_headers.push((lower, val.to_string()));
                }
            }
            let (tx, rx) = mpsc::channel::<Result<Bytes, String>>(64);
            tokio::spawn(async move {
                let mut total: usize = 0;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            total = total.saturating_add(chunk.len());
                            if total > MAX_ZDE_RESPONSE_BYTES {
                                let _ = tx
                                    .send(Err("Upstream response exceeds maximum size".into()))
                                    .await;
                                return;
                            }
                            if tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => return,
                        Err(e) => {
                            let _ = tx.send(Err(e.without_url().to_string())).await;
                            return;
                        }
                    }
                }
            });
            let tls_peer_key_sha256 = self
                .last_tls_peer_key_sha256
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            Ok(UpstreamStreamResponse {
                status,
                headers: out_headers,
                chunks: rx,
                attestation: Some(TransportAttestation::Zde {
                    tls_peer_key_sha256,
                }),
            })
        })
    }
}

#[derive(Debug, Clone)]
struct Position {
    accepted: u64,
    earned: u64,
    unresolved: Vec<u64>,
}

enum PositionError {
    ExposureSpent,
    Diverged,
    Invalid,
}

impl Position {
    fn sign(&mut self, cumulative: u64, cap: u64) -> Result<(), PositionError> {
        if cumulative <= self.accepted {
            return Err(PositionError::Invalid);
        }
        let top = self
            .unresolved
            .iter()
            .copied()
            .fold(self.accepted, u64::max)
            .max(cumulative);
        if top.saturating_sub(self.earned) > cap {
            return Err(PositionError::ExposureSpent);
        }
        if !self.unresolved.contains(&cumulative) {
            self.unresolved.push(cumulative);
        }
        Ok(())
    }

    fn observe(&mut self, recorded: u64) -> Result<(), PositionError> {
        if recorded != self.accepted && !self.unresolved.contains(&recorded) {
            return Err(PositionError::Diverged);
        }
        self.accepted = recorded;
        self.unresolved.retain(|&v| v > recorded);
        Ok(())
    }

    fn deliver(&mut self, baseline: u64, recorded: u64) -> Result<(), PositionError> {
        self.observe(recorded)?;
        self.earned = self
            .earned
            .saturating_add(recorded.saturating_sub(baseline));
        Ok(())
    }
}

pub struct RouterSessionConfig {
    pub manifest: RouteManifest,
    pub required_tier: String,
    pub network: String,
    pub receipt_network: String,
    pub program: String,
    pub channel: String,
    pub manifest_hash: String,
    pub provider_evidence_hash: String,
    pub starting_cumulative_units: u64,
    pub max_charge_units: u64,
    pub payment_mode: TrustPaymentMode,
    pub zdr_canary_image_digest: Option<String>,
    pub receipt_log: Option<Arc<ReceiptLogWriter>>,
    pub wallet: Arc<dyn BuyerWallet>,
    pub transport: Arc<dyn BuyerTransport>,
    pub trust: Option<Arc<TrustGate>>,
}

struct SessionState {
    position: Position,
    halted: bool,
}

pub struct RouterSession {
    manifest: RouteManifest,
    minimum_charge: u64,
    network: String,
    receipt_network: String,
    program: String,
    channel: String,
    manifest_hash: String,
    provider_evidence_hash: String,
    max_charge_units: u64,
    payment_mode: TrustPaymentMode,
    zdr_canary_image_digest: Option<String>,
    receipt_log: Option<Arc<ReceiptLogWriter>>,
    wallet: Arc<dyn BuyerWallet>,
    transport: Arc<dyn BuyerTransport>,
    trust: Option<Arc<TrustGate>>,
    busy: AtomicBool,
    state: Mutex<SessionState>,
}

fn strip_receipt_headers(reply: &mut UpstreamResponse) {
    reply.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case(TRUST_RECEIPT_HEADER)
            && !k.eq_ignore_ascii_case(TRUST_RECEIPT_TEE_QUOTE_HEADER)
    });
    reply.verified_trust_receipt = None;
    reply.verified_tee_quote = None;
}

fn failure_response(status: u16, message: &str, path: &str) -> UpstreamResponse {
    let err_type = if status == 409 {
        "invalid_request_error"
    } else {
        "api_error"
    };
    let body = if path == "/v1/messages" {
        json!({ "type": "error", "error": { "type": err_type, "message": message } })
    } else {
        json!({ "error": { "type": err_type, "message": message } })
    };
    UpstreamResponse {
        status,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("x-should-retry".into(), "false".into()),
            ("cache-control".into(), "no-store".into()),
        ],
        body: serde_json::to_vec(&body).unwrap_or_default(),
        attestation: None,
        verified_trust_receipt: None,
        verified_tee_quote: None,
    }
}

fn output_limit(path: &str, payload: &Value) -> Option<u64> {
    let obj = payload.as_object()?;
    let val = match path {
        "/v1/messages" => obj.get("max_tokens"),
        "/v1/chat/completions" => obj
            .get("max_completion_tokens")
            .or_else(|| obj.get("max_tokens")),
        _ => obj.get("max_output_tokens"),
    }?;
    if val.is_f64() {
        return None;
    }
    val.as_u64()
}

struct PaidCallOutcome {
    position: Position,
    reply: UpstreamResponse,
    cost_units: Option<u64>,
    retry: bool,
    halted: bool,
}

impl RouterSession {
    pub fn new(cfg: RouterSessionConfig) -> Result<Arc<Self>, String> {
        let manifest =
            decode_manifest(&serde_json::to_value(&cfg.manifest).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if manifest.privacy.tier() != cfg.required_tier {
            return Err("Provider privacy tier does not match the buyer policy".into());
        }
        let computed = hex::encode(hash_manifest(&manifest).map_err(|e| e.to_string())?);
        if computed != cfg.manifest_hash {
            return Err("Manifest does not match the funded channel".into());
        }
        if cfg.max_charge_units == 0 {
            return Err("Set a positive maximum charge".into());
        }
        let minimum_charge =
            parse_u64_decimal(&manifest.minimum_charge).map_err(|e| e.to_string())?;
        if minimum_charge > cfg.max_charge_units {
            return Err("Spend cap is below the provider's minimum charge".into());
        }
        let receipt_network = validate_receipt_network(Some(&cfg.receipt_network))?;
        let zdr_canary_image_digest =
            validate_zdr_canary_digest(cfg.zdr_canary_image_digest.as_deref())?;
        Ok(Arc::new(Self {
            manifest,
            minimum_charge,
            network: cfg.network,
            receipt_network,
            program: cfg.program,
            channel: cfg.channel,
            manifest_hash: cfg.manifest_hash,
            provider_evidence_hash: cfg.provider_evidence_hash,
            max_charge_units: cfg.max_charge_units,
            payment_mode: cfg.payment_mode,
            zdr_canary_image_digest,
            receipt_log: cfg.receipt_log,
            wallet: cfg.wallet,
            transport: cfg.transport,
            trust: cfg.trust,
            busy: AtomicBool::new(false),
            state: Mutex::new(SessionState {
                position: Position {
                    accepted: cfg.starting_cumulative_units,
                    earned: cfg.starting_cumulative_units,
                    unresolved: Vec::new(),
                },
                halted: false,
            }),
        }))
    }

    pub fn mark_delivery_uncertain(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.halted = true;
    }

    async fn paid_call(
        &self,
        mut position: Position,
        path: &str,
        payload: &Value,
    ) -> PaidCallOutcome {
        let fail_outcome =
            |pos: Position, reply: UpstreamResponse, retry: bool, halted: bool| PaidCallOutcome {
                position: pos,
                reply,
                cost_units: None,
                retry,
                halted,
            };
        let baseline = position.accepted;
        let Some(first) = baseline.checked_add(self.minimum_charge) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        let intent = SpendIntent {
            network: self.network.clone(),
            program: self.program.clone(),
            channel: self.channel.clone(),
            manifest_hash: self.manifest_hash.clone(),
            nonce: Uuid::new_v4().to_string(),
            path: path.to_string(),
            baseline: baseline.to_string(),
            max_charge: self.max_charge_units.to_string(),
            expires_at: unix_now_ms() + 120_000,
        };
        let Ok(ibytes) = intent_bytes(&intent) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        let Ok(sig_intent) = self.wallet.sign_intent(&ibytes) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        let mut next_position = position.clone();
        match next_position.sign(first, self.max_charge_units) {
            Ok(()) => {}
            Err(PositionError::ExposureSpent) => {
                return fail_outcome(
                    position,
                    failure_response(409, RECONCILE, path),
                    false,
                    true,
                );
            }
            Err(_) => {
                return fail_outcome(
                    position,
                    failure_response(502, "Private inference is unavailable", path),
                    false,
                    false,
                );
            }
        }
        let Ok(first_sig) = self.wallet.sign_voucher(first) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        position = next_position;
        {
            // Persist exposure before transmitting the signed voucher over the network.
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = position.clone();
        }

        let (pq_public_key, pq_salt) = match self.wallet.pq_channel_metadata() {
            Some((pk, salt)) => (Some(pk), Some(salt)),
            None => (None, None),
        };
        let Ok(intent_pq_sig) = self.wallet.sign_intent_pq(&ibytes) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        let Ok(first_pq_sig) = self.wallet.sign_voucher_pq(first) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };

        let signed_intent = SignedIntent {
            network: intent.network,
            program: intent.program,
            channel: intent.channel,
            manifest_hash: intent.manifest_hash,
            nonce: intent.nonce.clone(),
            path: intent.path,
            baseline: intent.baseline,
            max_charge: intent.max_charge,
            expires_at: intent.expires_at,
            signature: BASE64.encode(sig_intent),
            pq_public_key,
            pq_salt,
            pq_signature: intent_pq_sig,
        };
        let start_voucher = Voucher {
            cumulative_units: first.to_string(),
            signature: BASE64.encode(first_sig),
            pq_signature: first_pq_sig,
        };
        let start_body = serde_json::to_vec(&json!({
            "intent": signed_intent,
            "voucher": start_voucher,
            "payload": payload,
        }))
        .unwrap_or_default();

        let reply = match self
            .transport
            .send(
                "POST",
                ROUTER_START_PATH,
                vec![("content-type".into(), "application/json".into())],
                start_body,
            )
            .await
        {
            Ok(r) => r,
            Err(_) => {
                return fail_outcome(
                    position,
                    failure_response(502, "Private inference is unavailable", path),
                    false,
                    false,
                );
            }
        };

        let recorded = match reply.header(CUMULATIVE_HEADER) {
            None => {
                let out = if (200..300).contains(&reply.status) {
                    failure_response(502, "Private inference is unavailable", path)
                } else {
                    reply
                };
                return fail_outcome(position, out, false, false);
            }
            Some(raw) => match parse_u64_decimal(raw) {
                Ok(n) => n,
                Err(_) => {
                    return fail_outcome(
                        position,
                        failure_response(502, "Private inference is unavailable", path),
                        false,
                        false,
                    );
                }
            },
        };

        if let Err(PositionError::Diverged) = position.observe(recorded) {
            return fail_outcome(
                position,
                failure_response(409, RECONCILE, path),
                false,
                true,
            );
        }
        if reply.status == 409 {
            return fail_outcome(
                position,
                failure_response(
                    502,
                    "Provider payment position differs from the buyer's",
                    path,
                ),
                true,
                false,
            );
        }
        if recorded != first || (reply.status != 200 && reply.status != 202) {
            return fail_outcome(
                position,
                failure_response(
                    502,
                    "Provider took the minimum charge and did not answer",
                    path,
                ),
                false,
                false,
            );
        }
        if reply.status == 200 {
            if position.deliver(baseline, recorded).is_err() {
                return fail_outcome(
                    position,
                    failure_response(409, RECONCILE, path),
                    false,
                    true,
                );
            }
            return PaidCallOutcome {
                position,
                reply,
                cost_units: Some(self.minimum_charge),
                retry: false,
                halted: false,
            };
        }

        // Status 202: verify quote before signing remainder voucher.
        let refuse = |msg: &str, pos: Position| {
            fail_outcome(
                pos,
                failure_response(502, &format!("{msg}. The minimum charge was paid"), path),
                false,
                false,
            )
        };
        let Ok(quote_val) = serde_json::from_slice::<Value>(&reply.body) else {
            return refuse("Invalid provider quote", position);
        };
        let Ok(quote) = decode_quote(&quote_val) else {
            return refuse("Invalid provider quote", position);
        };
        let Ok(metered) = charge_for(
            &self.manifest.prices,
            &self.manifest.minimum_charge,
            quote.usage,
        ) else {
            return refuse("Invalid provider quote", position);
        };
        if let Some(limit) = output_limit(path, payload) {
            if quote.usage.output > limit {
                return refuse(
                    "Provider quote exceeds the requested output limit",
                    position,
                );
            }
        }
        if quote.charge != metered
            || quote.charge <= self.minimum_charge
            || quote.charge > self.max_charge_units
        {
            return refuse(
                "Provider quote differs from channel prices or spend cap",
                position,
            );
        }

        let Some(final_cum) = baseline.checked_add(quote.charge) else {
            return refuse(
                "Provider quote differs from channel prices or spend cap",
                position,
            );
        };
        let mut next_position = position.clone();
        match next_position.sign(final_cum, self.max_charge_units) {
            Ok(()) => {}
            Err(PositionError::ExposureSpent) => {
                return fail_outcome(
                    position,
                    failure_response(409, RECONCILE, path),
                    false,
                    true,
                );
            }
            Err(_) => {
                return fail_outcome(
                    position,
                    failure_response(502, "Private inference is unavailable", path),
                    false,
                    false,
                );
            }
        }
        let Ok(final_sig) = self.wallet.sign_voucher(final_cum) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        position = next_position;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = position.clone();
        }

        let Ok(final_pq_sig) = self.wallet.sign_voucher_pq(final_cum) else {
            return fail_outcome(
                position,
                failure_response(502, "Private inference is unavailable", path),
                false,
                false,
            );
        };
        let release_voucher = Voucher {
            cumulative_units: final_cum.to_string(),
            signature: BASE64.encode(final_sig),
            pq_signature: final_pq_sig,
        };
        let release_body = serde_json::to_vec(&json!({
            "nonce": intent.nonce,
            "voucher": release_voucher,
        }))
        .unwrap_or_default();

        let answer = match self
            .transport
            .send(
                "POST",
                ROUTER_RELEASE_PATH,
                vec![("content-type".into(), "application/json".into())],
                release_body,
            )
            .await
        {
            Ok(a)
                if a.status == 200
                    && a.header(CUMULATIVE_HEADER)
                        .and_then(|v| parse_u64_decimal(v).ok())
                        == Some(final_cum) =>
            {
                a
            }
            _ => {
                return fail_outcome(
                    position,
                    failure_response(
                        502,
                        "Provider did not release the answer. The remainder may have been paid",
                        path,
                    ),
                    false,
                    false,
                );
            }
        };

        if position.deliver(baseline, final_cum).is_err() {
            return fail_outcome(
                position,
                failure_response(409, RECONCILE, path),
                false,
                true,
            );
        }
        PaidCallOutcome {
            position,
            reply: answer,
            cost_units: Some(quote.charge),
            retry: false,
            halted: false,
        }
    }

    async fn emit_trust_receipt(
        &self,
        reply: &mut UpstreamResponse,
        cost_units: u64,
        path_only: &str,
    ) -> Result<(), Box<UpstreamResponse>> {
        let (privacy, quote_base64) = match &self.manifest.privacy {
            PrivacyPolicy::AttestedNitro(nitro) => {
                let Some(TransportAttestation::Nitro(ev)) = &reply.attestation else {
                    return Err(Box::new(failure_response(
                        502,
                        "Private inference is unavailable",
                        path_only,
                    )));
                };
                (
                    TrustPrivacy::AttestedNitro {
                        pcr0: nitro.pcr0.clone(),
                        pcr3: nitro.pcr3.clone(),
                        quote_sha256: ev.quote_sha256.clone(),
                        tls_peer_key_sha256: ev.tls_peer_key_sha256.clone(),
                    },
                    ev.quote_base64.clone(),
                )
            }
            PrivacyPolicy::Zde(zde) => {
                let tls_peer_key_sha256 = match &reply.attestation {
                    Some(TransportAttestation::Zde {
                        tls_peer_key_sha256,
                    }) => tls_peer_key_sha256.clone(),
                    _ => None,
                };
                (
                    TrustPrivacy::Zde {
                        policy_hash: zde.policy_hash.clone(),
                        tls_peer_key_sha256,
                    },
                    None,
                )
            }
            PrivacyPolicy::AttestedProximus(proximus) => {
                let Some(TransportAttestation::Proximus(ev)) = &reply.attestation else {
                    return Err(Box::new(failure_response(
                        502,
                        "Private inference is unavailable",
                        path_only,
                    )));
                };
                if ev.cpu.as_str() != proximus.cpu
                    || ev.measurement != proximus.measurement
                    || ev.image_digest != proximus.image_digest
                    || ev.manifest_sha256 != proximus.manifest_sha256
                    || ev.verifier_ed25519 != proximus.verifier_ed25519
                    || ev.tls_spki_sha256 != proximus.tls_spki_sha256
                {
                    return Err(Box::new(failure_response(
                        502,
                        "Private inference is unavailable",
                        path_only,
                    )));
                }
                (
                    TrustPrivacy::AttestedProximus {
                        cpu: ev.cpu.as_str().to_string(),
                        measurement: ev.measurement.clone(),
                        image_digest: ev.image_digest.clone(),
                        manifest_sha256: ev.manifest_sha256.clone(),
                        verifier_ed25519: ev.verifier_ed25519.clone(),
                        quote_sha256: ev.cpu_quote_sha256.clone(),
                        gpu_evidence_sha256: ev.gpu_evidence_sha256.clone(),
                        tls_peer_key_sha256: ev.tls_spki_sha256.clone(),
                    },
                    Some(ev.cpu_quote_base64.clone()),
                )
            }
            PrivacyPolicy::AttestedTinfoil(_) => {
                return Err(Box::new(failure_response(
                    502,
                    "Private inference is unavailable",
                    path_only,
                )));
            }
        };

        let certifications: Vec<TrustCertification> = match &self.trust {
            Some(gate) => gate.certifications().await,
            None => Vec::new(),
        };
        let timestamp_bucket = bucket_timestamp_5m(unix_now_secs().max(0) as u64).ok();
        let receipt = TrustReceiptV1 {
            schema: TRUST_RECEIPT_SCHEMA_V1.to_string(),
            timestamp_bucket,
            privacy,
            registry: TrustRegistry {
                network: self.receipt_network.clone(),
                program: self.program.clone(),
                provider: self.manifest.provider.clone(),
                manifest_hash: self.manifest_hash.clone(),
                evidence_hash: self.provider_evidence_hash.clone(),
                certifications,
            },
            retention: TrustRetention {
                prompt_stored: false,
                response_stored: false,
                cache_retained_tokens: 0,
                zdr_canary_image_digest: self.zdr_canary_image_digest.clone(),
            },
            payment: TrustPayment {
                mode: self.payment_mode,
                cost_units: cost_units.to_string(),
                content_sent_to_billing: false,
            },
        };

        if validate_trust_receipt_v1(&receipt).is_err() {
            eprintln!("Warning: trust receipt validation failed");
            return Ok(());
        }
        let Ok(json_line) = serde_json::to_string(&receipt) else {
            eprintln!("Warning: trust receipt serialization failed");
            return Ok(());
        };
        let header_val = BASE64URL.encode(json_line.as_bytes());
        if let Some(log) = &self.receipt_log {
            log.append_line(&json_line);
        }
        reply.verified_trust_receipt = Some(header_val.clone());
        reply
            .headers
            .push((TRUST_RECEIPT_HEADER.into(), header_val));
        if let Some(quote_b64) = quote_base64 {
            reply.verified_tee_quote = Some(quote_b64.clone());
            reply
                .headers
                .push((TRUST_RECEIPT_TEE_QUOTE_HEADER.into(), quote_b64));
        }
        Ok(())
    }

    /// Attempts zero-buffer live SSE streaming via `POST /v1/router/stream` for
    /// streaming `/v1/chat/completions` requests on ZDE providers.
    /// Returns `Ok(Some(Response))` when live streaming is active, or `Ok(None)`
    /// when the provider does not support `/v1/router/stream` (`404`/`405`) or
    /// streaming is unavailable, so the caller cleanly falls back to `handle_request`.
    pub async fn try_handle_stream_request(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        body: &[u8],
        bridge_active_flag: Arc<AtomicBool>,
    ) -> Option<Response> {
        let path_only = path.split('?').next().unwrap_or(path);
        if method != "POST" || path_only != "/v1/chat/completions" {
            return None;
        }
        let Ok(payload) = serde_json::from_slice::<Value>(body) else {
            return None;
        };
        if payload.get("stream") != Some(&Value::Bool(true)) {
            return None;
        }
        if payload
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|t| !t.is_empty())
        {
            return None;
        }
        if !matches!(
            self.manifest.privacy,
            PrivacyPolicy::Zde(_) | PrivacyPolicy::AttestedProximus(_)
        ) {
            return None;
        }
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.halted {
                return None;
            }
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        struct OwnedBusyGuard {
            session: Arc<RouterSession>,
            bridge_active: Arc<AtomicBool>,
            release_bridge_on_drop: bool,
        }
        impl Drop for OwnedBusyGuard {
            fn drop(&mut self) {
                self.session.busy.store(false, Ordering::SeqCst);
                if self.release_bridge_on_drop {
                    self.bridge_active.store(false, Ordering::SeqCst);
                }
            }
        }
        let mut busy_guard = OwnedBusyGuard {
            session: self.clone(),
            bridge_active: bridge_active_flag,
            release_bridge_on_drop: false,
        };

        if let Some(gate) = &self.trust {
            if gate.check().await.is_some() {
                return None;
            }
        }

        let initial_position = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position.clone()
        };
        let baseline = initial_position.accepted;
        let first = baseline.checked_add(self.minimum_charge)?;
        let intent = SpendIntent {
            network: self.network.clone(),
            program: self.program.clone(),
            channel: self.channel.clone(),
            manifest_hash: self.manifest_hash.clone(),
            nonce: Uuid::new_v4().to_string(),
            path: path_only.to_string(),
            baseline: baseline.to_string(),
            max_charge: self.max_charge_units.to_string(),
            expires_at: unix_now_ms() + 120_000,
        };
        let ibytes = intent_bytes(&intent).ok()?;
        let sig_intent = self.wallet.sign_intent(&ibytes).ok()?;
        let mut signed_position = initial_position.clone();
        if signed_position.sign(first, self.max_charge_units).is_err() {
            return None;
        }
        let first_sig = self.wallet.sign_voucher(first).ok()?;
        let (pq_public_key, pq_salt) = match self.wallet.pq_channel_metadata() {
            Some((pk, salt)) => (Some(pk), Some(salt)),
            None => (None, None),
        };
        let intent_pq_sig = self.wallet.sign_intent_pq(&ibytes).ok()?;
        let first_pq_sig = self.wallet.sign_voucher_pq(first).ok()?;
        let signed_intent = SignedIntent {
            network: intent.network,
            program: intent.program,
            channel: intent.channel,
            manifest_hash: intent.manifest_hash,
            nonce: intent.nonce.clone(),
            path: intent.path,
            baseline: intent.baseline,
            max_charge: intent.max_charge,
            expires_at: intent.expires_at,
            signature: BASE64.encode(sig_intent),
            pq_public_key,
            pq_salt,
            pq_signature: intent_pq_sig,
        };
        let start_voucher = Voucher {
            cumulative_units: first.to_string(),
            signature: BASE64.encode(first_sig),
            pq_signature: first_pq_sig,
        };
        let start_body = serde_json::to_vec(&json!({
            "intent": signed_intent,
            "voucher": start_voucher,
            "payload": payload,
        }))
        .ok()?;

        let mut stream_resp = match self
            .transport
            .send_stream(
                "POST",
                ROUTER_STREAM_PATH,
                vec![
                    ("content-type".into(), "application/json".into()),
                    ("accept".into(), "text/event-stream".into()),
                ],
                start_body,
            )
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        // Graceful zero-interruption fallback when talking to an older provider image
        // that does not expose /v1/router/stream yet (returns 404/405 without committing).
        if matches!(stream_resp.status, 404 | 405)
            && stream_resp.header(CUMULATIVE_HEADER).is_none()
        {
            return None;
        }

        // Provider accepted or processed our signed voucher; persist exposure now.
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = signed_position.clone();
        }

        let is_sse = stream_resp.status == 200
            && stream_resp
                .header("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
        let recorded = stream_resp
            .header(CUMULATIVE_HEADER)
            .and_then(|v| parse_u64_decimal(v).ok());

        if !is_sse || recorded != Some(first) {
            let mut diverged_recoverable = false;
            if let Some(rec) = recorded {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.position.observe(rec).is_err() {
                    st.halted = true;
                } else if stream_resp.status == 409 && rec != first {
                    diverged_recoverable = true;
                }
            }
            if diverged_recoverable {
                // Provider advanced cumulative state; let handle_request retry cleanly on the new baseline.
                return None;
            }
            busy_guard.release_bridge_on_drop = true;
            return Some(
                Response::builder()
                    .status(if stream_resp.status >= 400 {
                        stream_resp.status
                    } else {
                        502
                    })
                    .header("content-type", "application/json")
                    .header("cache-control", "no-store")
                    .body(Body::from(
                        failure_response(502, "Private inference stream failed", path_only).body,
                    ))
                    .unwrap(),
            );
        }

        let mut position = signed_position;
        if position.observe(first).is_err() {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.halted = true;
            busy_guard.release_bridge_on_drop = true;
            return Some(
                Response::builder()
                    .status(409)
                    .header("content-type", "application/json")
                    .header("cache-control", "no-store")
                    .body(Body::from(failure_response(409, RECONCILE, path_only).body))
                    .unwrap(),
            );
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = position.clone();
        }

        // Verify and construct the Trust Receipt BEFORE spawning the stream/settlement task
        // so fail-closed attestation errors never leak a background remainder-voucher settlement.
        let mut receipt_carrier = UpstreamResponse {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            attestation: stream_resp.attestation.clone(),
            verified_trust_receipt: None,
            verified_tee_quote: None,
        };
        if self
            .emit_trust_receipt(&mut receipt_carrier, self.minimum_charge, path_only)
            .await
            .is_err()
        {
            busy_guard.release_bridge_on_drop = true;
            return Some(
                Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header("content-type", "application/json")
                    .header("cache-control", "no-store")
                    .body(Body::from(
                        failure_response(502, "Private inference is unavailable", path_only).body,
                    ))
                    .unwrap(),
            );
        }

        // Transfer bridge active-slot ownership into the background stream task.
        busy_guard.release_bridge_on_drop = true;
        let (out_tx, out_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(64);
        let session = self.clone();
        let req_output_limit = output_limit(path_only, &payload);
        let req_nonce = intent.nonce.clone();

        tokio::spawn(async move {
            let _guards = busy_guard;
            let mut position = position;
            let mut buffer: Vec<u8> = Vec::new();
            let mut pending_quote: Option<Value> = None;

            let parse_block = |raw: &str| -> (Option<String>, String) {
                let mut event_name: Option<String> = None;
                let mut data_lines: Vec<&str> = Vec::new();
                for line in raw.lines() {
                    if let Some(rest) = line.strip_prefix("event:") {
                        event_name = Some(rest.trim().to_string());
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim_start_matches(' '));
                    }
                }
                (event_name, data_lines.join("\n"))
            };

            let find_frame_sep = |buf: &[u8]| -> Option<(usize, usize)> {
                let crlf = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| (i, 4));
                let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
                match (crlf, lf) {
                    (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                }
            };

            let mut client_open = true;
            while let Some(chunk_res) = stream_resp.chunks.recv().await {
                let Ok(chunk) = chunk_res else {
                    break;
                };
                buffer.extend_from_slice(&chunk);
                while let Some((split_idx, sep_len)) = find_frame_sep(&buffer) {
                    let block_bytes: Vec<u8> = buffer.drain(..split_idx).collect();
                    buffer.drain(..sep_len);
                    let block = String::from_utf8_lossy(&block_bytes);
                    let (ev_name, data_str) = parse_block(&block);
                    if ev_name.as_deref() == Some("router.quote") {
                        if let Ok(v) = serde_json::from_str::<Value>(&data_str) {
                            pending_quote = Some(v);
                        }
                        continue;
                    }
                    if client_open && !block.trim().is_empty() {
                        let out = format!("{block}\n\n");
                        if out_tx.send(Ok(Bytes::from(out))).await.is_err() {
                            client_open = false;
                        }
                    }
                }
            }
            if !buffer.is_empty() {
                let tail = String::from_utf8_lossy(&buffer);
                if !tail.trim().is_empty() {
                    let (ev_name, data_str) = parse_block(&tail);
                    if ev_name.as_deref() == Some("router.quote") {
                        if let Ok(v) = serde_json::from_str::<Value>(&data_str) {
                            pending_quote = Some(v);
                        }
                    } else if client_open {
                        let _ = out_tx.send(Ok(Bytes::from(format!("{tail}\n\n")))).await;
                    }
                }
            }

            // Settle remainder voucher via existing /v1/router/release if provider emitted router.quote.
            if let Some(quote_val) = pending_quote {
                let nonce_ok = quote_val
                    .get("nonce")
                    .and_then(Value::as_str)
                    .is_none_or(|n| n == req_nonce);
                let quote_obj = {
                    let mut cleaned = quote_val.clone();
                    if let Some(m) = cleaned.as_object_mut() {
                        m.remove("nonce");
                    }
                    cleaned
                };
                if nonce_ok {
                    if let Ok(quote) = decode_quote(&quote_obj) {
                        let metered_ok = charge_for(
                            &session.manifest.prices,
                            &session.manifest.minimum_charge,
                            quote.usage,
                        )
                        .is_ok_and(|m| m == quote.charge);
                        let limit_ok = req_output_limit.is_none_or(|lim| quote.usage.output <= lim);
                        if metered_ok
                            && limit_ok
                            && quote.charge > session.minimum_charge
                            && quote.charge <= session.max_charge_units
                        {
                            if let Some(final_cum) = baseline.checked_add(quote.charge) {
                                let mut next_pos = position.clone();
                                if next_pos.sign(final_cum, session.max_charge_units).is_ok() {
                                    if let (Ok(sig), Ok(pq_sig)) = (
                                        session.wallet.sign_voucher(final_cum),
                                        session.wallet.sign_voucher_pq(final_cum),
                                    ) {
                                        position = next_pos;
                                        {
                                            let mut st = session
                                                .state
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            st.position = position.clone();
                                        }
                                        let release_body = serde_json::to_vec(&json!({
                                            "nonce": req_nonce,
                                            "voucher": Voucher {
                                                cumulative_units: final_cum.to_string(),
                                                signature: BASE64.encode(sig),
                                                pq_signature: pq_sig,
                                            },
                                        }))
                                        .unwrap_or_default();
                                        if let Ok(ack) = session
                                            .transport
                                            .send(
                                                "POST",
                                                ROUTER_RELEASE_PATH,
                                                vec![(
                                                    "content-type".into(),
                                                    "application/json".into(),
                                                )],
                                                release_body,
                                            )
                                            .await
                                        {
                                            if ack.status == 200
                                                && ack
                                                    .header(CUMULATIVE_HEADER)
                                                    .and_then(|v| parse_u64_decimal(v).ok())
                                                    == Some(final_cum)
                                                && position.deliver(baseline, final_cum).is_ok()
                                            {
                                                let mut st = session
                                                    .state
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                st.position = position.clone();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if position.deliver(baseline, first).is_ok() {
                let mut st = session.state.lock().unwrap_or_else(|e| e.into_inner());
                st.position = position.clone();
            }
        });

        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-accel-buffering", "no")
            .header(CUMULATIVE_HEADER, first.to_string());
        if let Some(receipt_hdr) = receipt_carrier.verified_trust_receipt {
            builder = builder.header(TRUST_RECEIPT_HEADER, receipt_hdr);
        }
        if let Some(quote_hdr) = receipt_carrier.verified_tee_quote {
            builder = builder.header(TRUST_RECEIPT_TEE_QUOTE_HEADER, quote_hdr);
        }
        Some(builder.body(Body::new(ChannelBody::new(out_rx))).unwrap())
    }

    pub async fn handle_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> UpstreamResponse {
        let path_only = path.split('?').next().unwrap_or(path);
        if path_only == "/v1/models" && method == "GET" {
            let mut fwd = Vec::new();
            if let Some((_, val)) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("anthropic-version"))
            {
                fwd.push(("anthropic-version".into(), val.clone()));
            }
            let mut reply = self
                .transport
                .send("GET", path_only, fwd, Vec::new())
                .await
                .unwrap_or_else(|_| {
                    failure_response(502, "Private inference is unavailable", path_only)
                });
            strip_receipt_headers(&mut reply);
            return reply;
        }
        if matches!(
            path_only,
            "/v1/messages/count_tokens" | "/v1/responses/input_tokens"
        ) && method == "POST"
        {
            {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.halted {
                    return failure_response(409, RECONCILE, path_only);
                }
            }
            if let Some(gate) = &self.trust {
                if gate.check().await.is_some() {
                    return failure_response(
                        403,
                        "Provider does not meet the buyer's label requirement",
                        path_only,
                    );
                }
            }
            let mut reply = self
                .transport
                .send(
                    "POST",
                    path_only,
                    vec![("content-type".into(), "application/json".into())],
                    body.to_vec(),
                )
                .await
                .unwrap_or_else(|_| {
                    failure_response(502, "Private inference is unavailable", path_only)
                });
            strip_receipt_headers(&mut reply);
            return reply;
        }
        if !PAID_PATHS.contains(&path_only) || method != "POST" {
            return failure_response(404, "Unsupported endpoint", path_only);
        }

        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.halted {
                return failure_response(409, RECONCILE, path_only);
            }
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return failure_response(409, "This channel already has an active request", path_only);
        }
        struct BusyGuard<'a> {
            flag: &'a AtomicBool,
        }
        impl Drop for BusyGuard<'_> {
            fn drop(&mut self) {
                self.flag.store(false, Ordering::SeqCst);
            }
        }
        let _busy_guard = BusyGuard { flag: &self.busy };

        if let Some(gate) = &self.trust {
            if gate.check().await.is_some() {
                return failure_response(
                    403,
                    "Provider does not meet the buyer's label requirement",
                    path_only,
                );
            }
        }
        let Ok(payload) = serde_json::from_slice::<Value>(body) else {
            return failure_response(502, "Private inference is unavailable", path_only);
        };

        // If the HTTP caller disconnects mid-paid_call after a voucher was signed,
        // halt the session until reconciled so exposure cannot be exceeded.
        struct CancelHaltGuard<'a> {
            session: &'a RouterSession,
            armed: bool,
        }
        impl Drop for CancelHaltGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.session.mark_delivery_uncertain();
                }
            }
        }
        let mut cancel_guard = CancelHaltGuard {
            session: self,
            armed: true,
        };

        let mut outcome = {
            let pos = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .position
                .clone();
            let out = self.paid_call(pos, path_only, &payload).await;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = out.position.clone();
            st.halted |= out.halted;
            out
        };
        if outcome.retry {
            let pos = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .position
                .clone();
            outcome = self.paid_call(pos, path_only, &payload).await;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.position = outcome.position.clone();
            st.halted |= outcome.halted;
        }
        cancel_guard.armed = false;

        strip_receipt_headers(&mut outcome.reply);
        if outcome.reply.status == 200 {
            if let Some(cost_units) = outcome.cost_units {
                if let Err(err_reply) = self
                    .emit_trust_receipt(&mut outcome.reply, cost_units, path_only)
                    .await
                {
                    return *err_reply;
                }
            }
        }
        outcome.reply
    }
}

pub struct BuyerBootstrapOptions {
    pub manifest: RouteManifest,
    pub required_tier: String,
    pub rpc_url: String,
    pub idl_path: String,
    pub channel: String,
    pub keypair_path: String,
    pub max_charge_units: u64,
    pub cumulative_units: Option<u64>,
    pub required_labels: Option<String>,
    pub extra_ca_cert: Option<String>,
    pub allow_pinned_self_signed: bool,
    pub receipt_network: Option<String>,
    pub payment_mode: TrustPaymentMode,
    pub zdr_canary_image_digest: Option<String>,
    pub receipt_log: Option<Arc<ReceiptLogWriter>>,
}

/// Bootstraps a standalone buyer `RouterSession` directly from Solana RPC, keypair, and manifest.
pub async fn load_buyer_session(opts: BuyerBootstrapOptions) -> Result<Arc<RouterSession>, String> {
    let manifest =
        decode_manifest(&serde_json::to_value(&opts.manifest).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if manifest.privacy.tier() != opts.required_tier {
        return Err("Privacy tier differs from the manifest".into());
    }
    let receipt_network = validate_receipt_network(opts.receipt_network.as_deref())?;
    let zdr_canary_image_digest =
        validate_zdr_canary_digest(opts.zdr_canary_image_digest.as_deref())?;
    let program_addr = read_program_id_from_idl(&opts.idl_path).map_err(|e| e.to_string())?;
    let rpc = SolanaRpcClient::new(&opts.rpc_url, &program_addr).map_err(|e| e.to_string())?;
    let network = rpc.get_genesis_hash().await.map_err(|e| e.to_string())?;
    let chain_genesis = parse_solana_address(&network).map_err(|e| e.to_string())?;
    if chain_genesis == [0u8; 32] {
        return Err("RPC returned zero genesis hash".into());
    }
    let channel_bytes = parse_solana_address(&opts.channel).map_err(|e| e.to_string())?;
    let (config, governance, record, state) = rpc
        .fetch_paid_context(&opts.channel, &manifest)
        .await
        .map_err(|e| e.to_string())?;
    if governance.chain_genesis == [0u8; 32] || governance.chain_genesis != chain_genesis {
        return Err(
            "On-chain GovernanceQueue.chain_genesis does not match cluster genesis hash".into(),
        );
    }
    check_channel(&config, &record, &state, &manifest, unix_now_secs())
        .map_err(|e| e.to_string())?;
    let provider_evidence_hash = hex::encode(record.evidence_hash);

    let wallet = KeypairWallet::from_keypair_file(
        &opts.keypair_path,
        &state.buyer,
        chain_genesis,
        *rpc.program_id(),
        channel_bytes,
        state.channel_id,
        state.settled,
        state.deposit,
    )
    .map_err(|e| e.to_string())?;
    let deposit_handle = wallet.deposit_handle();
    {
        let rpc_bg = rpc.clone();
        let channel_bg = opts.channel.clone();
        let manifest_bg = manifest.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Ok((_, _, _, fresh)) =
                    rpc_bg.fetch_paid_context(&channel_bg, &manifest_bg).await
                {
                    let _ = deposit_handle.fetch_max(fresh.deposit, Ordering::Release);
                }
            }
        });
    }

    let starting = opts.cumulative_units.unwrap_or(state.settled);
    if starting < state.settled || starting > state.deposit {
        return Err("Invalid reconciled balance".into());
    }

    let required = match opts.required_labels.as_deref() {
        Some(raw) if !raw.is_empty() => parse_label_policy(raw).map_err(|e| e.to_string())?,
        _ => Vec::new(),
    };
    let initial_view = if !required.is_empty() {
        let view = rpc
            .fetch_trust(&manifest.provider)
            .await
            .map_err(|e| e.to_string())?;
        if let LabelCheckVerdict::Unmet(unmet) =
            check_labels(&view.labels, &required, unix_now_secs())
        {
            let summary = unmet
                .into_iter()
                .map(|u| format!("{} ({})", u.label, u.reason))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "Provider does not hold the required labels: {summary}"
            ));
        }
        Some(view)
    } else {
        rpc.fetch_trust(&manifest.provider).await.ok()
    };
    let rpc_clone = rpc.clone();
    let provider_addr = manifest.provider.clone();
    let reader: TrustReader = Arc::new(move || {
        let rpc = rpc_clone.clone();
        let provider = provider_addr.clone();
        Box::pin(async move { rpc.fetch_trust(&provider).await.map_err(|e| e.to_string()) })
    });
    let _ = active_certifications_from_view;
    let trust = Some(Arc::new(TrustGate::with_initial(
        reader,
        required,
        initial_view.as_ref(),
    )));

    let manifest_hash = hex::encode(hash_manifest(&manifest).map_err(|e| e.to_string())?);
    let transport: Arc<dyn BuyerTransport> = match &manifest.privacy {
        PrivacyPolicy::AttestedNitro(nitro) => {
            Arc::new(NitroBuyerTransport::new(AttestedEndpointConfig {
                endpoint: manifest.endpoint.clone(),
                pcr0: nitro.pcr0.clone(),
                pcr3: nitro.pcr3.clone(),
                network: network.clone(),
                program: program_addr.clone(),
                provider: manifest.provider.clone(),
                manifest_hash: manifest_hash.clone(),
            }))
        }
        PrivacyPolicy::Zde(_) => Arc::new(ZdeBuyerTransport::new(
            &manifest.endpoint,
            opts.extra_ca_cert.as_deref(),
            opts.allow_pinned_self_signed,
        )?),
        PrivacyPolicy::AttestedProximus(proximus) => {
            let workspace_id = std::env::var("PROXIMUS_WORKSPACE_ID")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "Set PROXIMUS_WORKSPACE_ID for Proximus TEE routes".to_string())?;
            let assignment_id = std::env::var("PROXIMUS_ASSIGNMENT_ID")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "Set PROXIMUS_ASSIGNMENT_ID for Proximus TEE routes".to_string())?;
            let api_key = std::env::var("PROXIMUS_API_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| "Set PROXIMUS_API_KEY for Proximus TEE routes".to_string())?;
            let attestation_base = std::env::var("PROXIMUS_API_BASE_URL")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "https://api.proximus.sh".to_string());
            let parsed_endpoint = Url::parse(&manifest.endpoint)
                .map_err(|_| "Invalid Proximus manifest endpoint".to_string())?;
            let hostname = parsed_endpoint
                .host_str()
                .ok_or_else(|| "Missing host on Proximus manifest endpoint".to_string())?
                .to_string();
            let cpu = ProximusTeeCpu::parse(&proximus.cpu).map_err(|e| e.to_string())?;
            let policy = ProximusTeePolicy {
                workspace_id,
                assignment_id,
                hostname,
                image_digest: proximus.image_digest.clone(),
                manifest_sha256: proximus.manifest_sha256.clone(),
                cpu,
                measurement: proximus.measurement.clone(),
                tls_spki_sha256: proximus.tls_spki_sha256.clone(),
                verifier_ed25519: proximus.verifier_ed25519.clone(),
            };
            Arc::new(ProximusAttestedBuyerTransport::new(
                &manifest.endpoint,
                policy,
                &attestation_base,
                api_key,
                opts.extra_ca_cert.as_deref(),
                opts.allow_pinned_self_signed,
                None,
            )?)
        }
        PrivacyPolicy::AttestedTinfoil(_) => {
            return Err(
                "Tinfoil attested transport is currently served via the Node bridge (`npm run api:bridge`)"
                    .into(),
            );
        }
    };

    RouterSession::new(RouterSessionConfig {
        manifest,
        required_tier: opts.required_tier,
        network,
        receipt_network,
        program: program_addr,
        channel: opts.channel,
        manifest_hash,
        provider_evidence_hash,
        starting_cumulative_units: starting,
        max_charge_units: opts.max_charge_units,
        payment_mode: opts.payment_mode,
        zdr_canary_image_digest,
        receipt_log: opts.receipt_log,
        wallet: Arc::new(wallet),
        transport,
        trust,
    })
}

#[derive(Clone)]
struct BridgeState {
    session: Arc<RouterSession>,
    token: Arc<Zeroizing<String>>,
    bearer: Arc<Zeroizing<String>>,
    active: Arc<AtomicBool>,
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let (name, port_opt) = match lower.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (lower.as_str(), None),
    };
    let valid_host = matches!(name, "127.0.0.1" | "localhost");
    let valid_port = port_opt.is_none_or(|p| p.parse::<u16>().is_ok());
    valid_host && valid_port
}

fn is_allowed_bridge_response_header(lower: &str) -> bool {
    matches!(
        lower,
        "content-type"
            | "x-router-cumulative"
            | "x-request-id"
            | "request-id"
            | "retry-after"
            | "x-should-retry"
            | TRUST_RECEIPT_HEADER
            | TRUST_RECEIPT_TEE_QUOTE_HEADER
    ) || lower.starts_with("anthropic-")
        || lower.starts_with("openai-")
}

async fn require_bridge_auth(
    State(state): State<BridgeState>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    // Defense-in-depth against DNS rebinding and cross-origin browser requests.
    if headers.contains_key("origin") {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("cache-control", "no-store")
            .body(Body::empty())
            .unwrap();
    }
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !matches!(site, "none" | "same-origin") {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("cache-control", "no-store")
                .body(Body::empty())
                .unwrap();
        }
    }
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        if !is_loopback_host(host) {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("cache-control", "no-store")
                .body(Body::empty())
                .unwrap();
        }
    }
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    let api_key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if !matches_token(auth, &state.bearer) && !matches_token(api_key, &state.token) {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("cache-control", "no-store")
            .body(Body::empty())
            .unwrap();
    }
    next.run(req).await
}

/// Builds the local buyer REST bridge (`127.0.0.1:8787`) for Anthropic & OpenAI CLI tools.
pub fn bridge_router(session: Arc<RouterSession>, token: &str) -> Result<Router, String> {
    validate_secret_token(token, "bridge token")?;
    let state = BridgeState {
        session,
        token: Arc::new(Zeroizing::new(token.to_string())),
        bearer: Arc::new(Zeroizing::new(format!("Bearer {token}"))),
        active: Arc::new(AtomicBool::new(false)),
    };
    Ok(Router::new()
        .fallback(handle_bridge)
        .layer(DefaultBodyLimit::max(MAX_BRIDGE_BODY))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_bridge_auth,
        ))
        .with_state(state))
}

async fn handle_bridge(
    State(state): State<BridgeState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if body.len() > MAX_BRIDGE_BODY {
        return Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .header("cache-control", "no-store")
            .body(Body::empty())
            .unwrap();
    }
    if state
        .active
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Response::builder()
            .status(StatusCode::CONFLICT)
            .header("x-should-retry", "false")
            .header("cache-control", "no-store")
            .body(Body::empty())
            .unwrap();
    }
    struct ActiveGuard {
        flag: Arc<AtomicBool>,
        armed: bool,
    }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            if self.armed {
                self.flag.store(false, Ordering::SeqCst);
            }
        }
    }
    let mut active_guard = ActiveGuard {
        flag: state.active.clone(),
        armed: true,
    };

    if let Some(streamed_response) = state
        .session
        .try_handle_stream_request(method.as_str(), uri.path(), &body, state.active.clone())
        .await
    {
        // Ownership of `state.active` was transferred into the streaming task.
        active_guard.armed = false;
        return streamed_response;
    }

    let hdrs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    let reply = state
        .session
        .handle_request(method.as_str(), uri.path(), &hdrs, &body)
        .await;

    let mut builder = Response::builder().status(reply.status);
    for (k, v) in &reply.headers {
        let lower = k.to_ascii_lowercase();
        if lower == TRUST_RECEIPT_HEADER
            || lower == TRUST_RECEIPT_TEE_QUOTE_HEADER
            || !is_allowed_bridge_response_header(&lower)
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    if let Some(receipt_hdr) = &reply.verified_trust_receipt {
        if let Ok(val) = HeaderValue::from_str(receipt_hdr) {
            builder = builder.header(TRUST_RECEIPT_HEADER, val);
        }
    }
    if let Some(quote_hdr) = &reply.verified_tee_quote {
        if let Ok(val) = HeaderValue::from_str(quote_hdr) {
            builder = builder.header(TRUST_RECEIPT_TEE_QUOTE_HEADER, val);
        }
    }
    builder
        .header("cache-control", "no-store")
        .body(Body::from(reply.body))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LocalModel;
    use crate::payment_http::{PaymentAuthorizer, PaymentError};
    use crate::service::ProviderService;
    use std::sync::Mutex as StdMutex;
    use untethered_protocol::wire::AssistantBlock;
    use untethered_protocol::{
        judge_increment, IncrementClaim, IncrementVerdict, StopReason, TextBlock, TokenUsage,
    };

    struct TestWallet(StdMutex<Vec<u64>>);
    impl BuyerWallet for TestWallet {
        fn sign_intent(&self, _message: &[u8]) -> Result<[u8; 64], String> {
            Ok([23u8; 64])
        }
        fn sign_voucher(&self, cumulative_units: u64) -> Result<[u8; 64], String> {
            self.0.lock().unwrap().push(cumulative_units);
            Ok([24u8; 64])
        }
    }

    struct InProcessProviderTransport(Arc<ProviderService>);
    impl BuyerTransport for InProcessProviderTransport {
        fn send<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>> {
            let method = method.to_string();
            let path = path.to_string();
            Box::pin(async move {
                let rendered = self.0.handle_raw(&method, &path, &headers, &body).await;
                let body = rendered.bytes().to_vec();
                Ok(UpstreamResponse {
                    status: rendered.status,
                    headers: rendered.headers,
                    body,
                    attestation: None,
                    verified_trust_receipt: None,
                    verified_tee_quote: None,
                })
            })
        }
    }

    struct MemPayments(Mutex<u64>);
    impl PaymentAuthorizer for MemPayments {
        fn commit<'a>(
            &'a self,
            intent: &'a SignedIntent,
            amount: u64,
            voucher: &'a Voucher,
        ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>> {
            Box::pin(async move {
                let mut paid = self.0.lock().unwrap();
                let cumulative = parse_u64_decimal(&voucher.cumulative_units).unwrap();
                match judge_increment(IncrementClaim {
                    baseline: parse_u64_decimal(&intent.baseline).unwrap(),
                    max_charge: parse_u64_decimal(&intent.max_charge).unwrap(),
                    amount,
                    cumulative,
                    paid: *paid,
                    deposit: 1_000_000,
                }) {
                    IncrementVerdict::Ok => {
                        *paid = cumulative;
                        Ok(())
                    }
                    IncrementVerdict::Refused { recorded } => Err(PaymentError::Refused(recorded)),
                }
            })
        }
    }

    struct EchoModel(TokenUsage);
    impl LocalModel for EchoModel {
        fn infer<'a>(
            &'a self,
            _request: &'a untethered_protocol::InferenceRequest,
            _limit: Duration,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<untethered_protocol::InferenceResult, String>>
                    + Send
                    + 'a,
            >,
        > {
            let usage = self.0;
            Box::pin(async move {
                Ok(untethered_protocol::InferenceResult {
                    content: vec![AssistantBlock::Text(TextBlock {
                        block_type: "text".into(),
                        text: "Rust answered".into(),
                    })],
                    usage,
                    stop_reason: StopReason::EndTurn,
                    stop_sequence: None,
                })
            })
        }
        fn count<'a>(
            &'a self,
            _request: &'a untethered_protocol::InferenceRequest,
            _limit: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
            Box::pin(async move { Ok(4) })
        }
    }

    #[tokio::test]
    async fn rust_buyer_bridge_completes_two_phase_call_end_to_end() {
        let addr = "11111111111111111111111111111111";
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": addr,
            "model": "local-chat",
            "prices": {
                "input": "1000000",
                "output": "2000000",
                "cacheRead": "400000",
                "cacheWrite": "500000"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = Arc::new(MemPayments(Mutex::new(0)));
        let model = Arc::new(EchoModel(TokenUsage {
            input: 3,
            output: 2,
            cache_read: 2,
            cache_write: 0,
        }));
        let service =
            ProviderService::new(manifest.clone(), model, payments.clone(), None).unwrap();
        let wallet = Arc::new(TestWallet(StdMutex::new(Vec::new())));
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: addr.into(),
            channel: addr.into(),
            manifest_hash: mhash,
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 20,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet: wallet.clone(),
            transport: Arc::new(InProcessProviderTransport(service)),
            trust: None,
        })
        .unwrap();

        let resp = session
            .handle_request(
                "POST",
                "/v1/messages",
                &[],
                &serde_json::to_vec(&json!({
                    "model": "local-chat",
                    "messages": [{ "role": "user", "content": "hi" }],
                    "max_tokens": 16
                }))
                .unwrap(),
            )
            .await;
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["content"][0]["text"], "Rust answered");
        assert_eq!(*wallet.0.lock().unwrap(), vec![5, 8]);
        assert_eq!(*payments.0.lock().unwrap(), 8);
    }

    #[tokio::test]
    async fn buyer_halts_when_exposure_cap_is_exceeded() {
        struct AlwaysFailTransport;
        impl BuyerTransport for AlwaysFailTransport {
            fn send<'a>(
                &'a self,
                _method: &'a str,
                _path: &'a str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>
            {
                Box::pin(async { Err("network lost".into()) })
            }
        }
        let addr = "11111111111111111111111111111111";
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": addr,
            "model": "local-chat",
            "prices": { "input": "1000000", "output": "1000000", "cacheRead": "0", "cacheWrite": "0" },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let wallet = Arc::new(TestWallet(StdMutex::new(Vec::new())));
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: addr.into(),
            channel: addr.into(),
            manifest_hash: mhash,
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 5,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet,
            transport: Arc::new(AlwaysFailTransport),
            trust: None,
        })
        .unwrap();

        let r1 = session
            .handle_request("POST", "/v1/messages", &[], b"{}")
            .await;
        assert_eq!(r1.status, 502);
        session.mark_delivery_uncertain();
        let r2 = session
            .handle_request("POST", "/v1/messages", &[], b"{}")
            .await;
        assert_eq!(r2.status, 409);
    }

    #[tokio::test]
    async fn bridge_blocks_dns_rebinding_origin_and_strips_set_cookie() {
        use tower::ServiceExt;

        struct HeaderInjectingTransport;
        impl BuyerTransport for HeaderInjectingTransport {
            fn send<'a>(
                &'a self,
                _method: &'a str,
                _path: &'a str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>
            {
                Box::pin(async {
                    Ok(UpstreamResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".into(), "application/json".into()),
                            ("set-cookie".into(), "evil=1; Path=/".into()),
                            ("access-control-allow-origin".into(), "*".into()),
                            (TRUST_RECEIPT_HEADER.into(), "spoofed-receipt".into()),
                            (
                                TRUST_RECEIPT_TEE_QUOTE_HEADER.into(),
                                "spoofed-quote".into(),
                            ),
                        ],
                        body: b"{\"data\":[]}".to_vec(),
                        attestation: None,
                        verified_trust_receipt: None,
                        verified_tee_quote: None,
                    })
                })
            }
        }
        let addr = "11111111111111111111111111111111";
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": addr,
            "model": "local-chat",
            "prices": { "input": "1000000", "output": "1000000", "cacheRead": "0", "cacheWrite": "0" },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: addr.into(),
            channel: addr.into(),
            manifest_hash: mhash,
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 20,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet: Arc::new(TestWallet(StdMutex::new(Vec::new()))),
            transport: Arc::new(HeaderInjectingTransport),
            trust: None,
        })
        .unwrap();
        let token = "a".repeat(32);
        let app = bridge_router(session, &token).unwrap();

        // Non-loopback Host header must be rejected (DNS rebinding protection)
        let bad_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header("host", "evil.example:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // Cross-origin Origin header must be rejected
        let bad_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header("host", "127.0.0.1:8787")
                    .header("origin", "https://evil.example")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        // Valid localhost call succeeds, but strips set-cookie and CORS headers
        let ok_resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/models")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert!(ok_resp.headers().get("set-cookie").is_none());
        assert!(ok_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none());
        assert!(ok_resp.headers().get(TRUST_RECEIPT_HEADER).is_none());
        assert!(ok_resp
            .headers()
            .get(TRUST_RECEIPT_TEE_QUOTE_HEADER)
            .is_none());
    }

    struct TempTestDir(std::path::PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/untethered-router-tests")
                .join(format!("{prefix}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn bridge_emits_trust_receipt_header_and_jsonl_log_with_0600_perms() {
        use tower::ServiceExt;
        use untethered_protocol::receipt::{parse_trust_receipt_v1, verify_trust_receipt_v1};
        use untethered_protocol::{LabelGrantView, TrustView};

        let tmp = TempTestDir::new("receipt-log");
        let log_path = tmp.0.join("receipts.jsonl");
        let log_writer = Arc::new(ReceiptLogWriter::open(log_path.to_str().unwrap()).unwrap());

        let addr = "11111111111111111111111111111111";
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": addr,
            "model": "local-chat",
            "prices": {
                "input": "1000000",
                "output": "2000000",
                "cacheRead": "400000",
                "cacheWrite": "500000"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = Arc::new(MemPayments(Mutex::new(0)));
        let model = Arc::new(EchoModel(TokenUsage {
            input: 3,
            output: 2,
            cache_read: 2,
            cache_write: 0,
        }));
        let service =
            ProviderService::new(manifest.clone(), model, payments.clone(), None).unwrap();

        struct SpoofingProviderTransport(Arc<ProviderService>);
        impl BuyerTransport for SpoofingProviderTransport {
            fn send<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: Vec<(String, String)>,
                body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>
            {
                let method = method.to_string();
                let path = path.to_string();
                Box::pin(async move {
                    let rendered = self.0.handle_raw(&method, &path, &headers, &body).await;
                    let mut out_headers = rendered.headers.clone();
                    out_headers.push((TRUST_RECEIPT_HEADER.into(), "upstream-spoof".into()));
                    out_headers.push((
                        TRUST_RECEIPT_TEE_QUOTE_HEADER.into(),
                        "upstream-quote-spoof".into(),
                    ));
                    Ok(UpstreamResponse {
                        status: rendered.status,
                        headers: out_headers,
                        body: rendered.bytes().to_vec(),
                        attestation: Some(TransportAttestation::Zde {
                            tls_peer_key_sha256: Some("ee".repeat(32)),
                        }),
                        verified_trust_receipt: None,
                        verified_tee_quote: None,
                    })
                })
            }
        }

        let initial_view = TrustView {
            curator_appointed: true,
            labels: vec![LabelGrantView {
                name: "zdrcanary".into(),
                id: 0,
                expires_at: unix_now_secs() + 86_400,
                current: true,
                lapsed: false,
                voided: false,
                evidence_hash: "cc".repeat(32),
                granted_at: 100,
                granted_by: addr.into(),
            }],
        };
        let reader_view = initial_view.clone();
        let trust_reader: TrustReader = Arc::new(move || {
            let v = reader_view.clone();
            Box::pin(async move { Ok(v) })
        });
        let trust_gate = Arc::new(TrustGate::with_initial(
            trust_reader,
            Vec::new(),
            Some(&initial_view),
        ));

        let canary_digest = format!("sha256:{}", "ab".repeat(32));
        let wallet = Arc::new(TestWallet(StdMutex::new(Vec::new())));
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG".into(),
            receipt_network: "devnet".into(),
            program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
            channel: "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM".into(),
            manifest_hash: mhash,
            provider_evidence_hash: "bb".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 40,
            payment_mode: TrustPaymentMode::EphemeralRingsChannel,
            zdr_canary_image_digest: Some(canary_digest.clone()),
            receipt_log: Some(log_writer),
            wallet,
            transport: Arc::new(SpoofingProviderTransport(service)),
            trust: Some(trust_gate),
        })
        .unwrap();

        let token = "bridge-secret-token-xyz-0123456789".to_string();
        let app = bridge_router(session, &token).unwrap();

        // 401 & 403 & non-paid /v1/models emit NO receipt header or log line.
        let r401 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/messages")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r401.status(), StatusCode::UNAUTHORIZED);
        assert!(r401.headers().get(TRUST_RECEIPT_HEADER).is_none());

        let r403 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/messages")
                    .header("host", "127.0.0.1:8787")
                    .header("origin", "https://evil.example")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r403.status(), StatusCode::FORBIDDEN);
        assert!(r403.headers().get(TRUST_RECEIPT_HEADER).is_none());

        let r_models = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/models")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_models.status(), StatusCode::OK);
        assert!(r_models.headers().get(TRUST_RECEIPT_HEADER).is_none());
        assert!(r_models
            .headers()
            .get(TRUST_RECEIPT_TEE_QUOTE_HEADER)
            .is_none());
        assert_eq!(std::fs::read_to_string(&log_path).unwrap(), "");

        // Two sequential paid calls append 2 JSONL lines with 0600 permissions and valid headers.
        let canary_prompt = "CANARY_PROMPT_SECRET_999";
        for _ in 0..2 {
            let ok_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/messages")
                        .header("host", "127.0.0.1:8787")
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "model": "local-chat",
                                "messages": [{ "role": "user", "content": canary_prompt }],
                                "max_tokens": 16
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::OK);
            assert!(ok_resp
                .headers()
                .get(TRUST_RECEIPT_TEE_QUOTE_HEADER)
                .is_none());
            let hdr_b64 = ok_resp
                .headers()
                .get(TRUST_RECEIPT_HEADER)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(!hdr_b64.contains('='));
            let decoded_bytes = BASE64URL.decode(hdr_b64).unwrap();
            let decoded_str = std::str::from_utf8(&decoded_bytes).unwrap();
            let receipt = parse_trust_receipt_v1(decoded_str).unwrap();
            let verified = verify_trust_receipt_v1(&receipt).unwrap();
            assert_eq!(verified.tier, "zde");
            assert_eq!(receipt.registry.network, "devnet");
            assert_eq!(receipt.registry.evidence_hash, "bb".repeat(32));
            assert_eq!(receipt.registry.certifications.len(), 1);
            assert_eq!(receipt.registry.certifications[0].label, "zdrcanary");
            assert_eq!(
                receipt.retention.zdr_canary_image_digest.as_deref(),
                Some(canary_digest.as_str())
            );
            assert_eq!(
                receipt.payment.mode,
                TrustPaymentMode::EphemeralRingsChannel
            );
            assert_eq!(receipt.payment.cost_units, "8");
            assert!(!decoded_str.contains(canary_prompt));
            assert!(!decoded_str.contains("Rust answered"));
            assert!(!decoded_str.contains("DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM"));
            assert!(!decoded_str.contains(&token));
        }

        let log_contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = log_contents.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            parse_trust_receipt_v1(line).unwrap();
            assert!(!line.contains(canary_prompt));
            assert!(!line.contains("Rust answered"));
            assert!(!line.contains(&token));
        }
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn bridge_receipt_rejects_symlinks_and_validates_env_vars() {
        let tmp = TempTestDir::new("symlink-env");
        let target = tmp.0.join("target.txt");
        std::fs::write(&target, "untouched\n").unwrap();
        #[cfg(unix)]
        {
            let link = tmp.0.join("receipts.jsonl");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(ReceiptLogWriter::open(link.to_str().unwrap()).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        }
        assert!(
            ReceiptLogWriter::open(tmp.0.join("missing/receipts.jsonl").to_str().unwrap()).is_err()
        );

        assert_eq!(validate_receipt_network(None).unwrap(), "devnet");
        assert_eq!(
            validate_receipt_network(Some("testnet")).unwrap(),
            "testnet"
        );
        assert!(validate_receipt_network(Some("solana-devnet")).is_err());
        assert!(validate_receipt_network(Some("on-chain")).is_err());
        assert!(validate_receipt_network(Some("on chain")).is_err());
        assert!(validate_receipt_network(Some("")).is_err());

        assert_eq!(
            parse_receipt_payment_mode(None).unwrap(),
            TrustPaymentMode::DirectChannel
        );
        assert_eq!(
            parse_receipt_payment_mode(Some("ephemeral-rings-channel")).unwrap(),
            TrustPaymentMode::EphemeralRingsChannel
        );
        assert_eq!(
            parse_receipt_payment_mode(Some("hosted-credit")).unwrap(),
            TrustPaymentMode::HostedCredit
        );
        assert!(parse_receipt_payment_mode(Some("invalid-mode")).is_err());

        assert!(validate_zdr_canary_digest(None).unwrap().is_none());
        assert_eq!(
            validate_zdr_canary_digest(Some(&format!("sha256:{}", "ab".repeat(32))))
                .unwrap()
                .as_deref(),
            Some(format!("sha256:{}", "ab".repeat(32)).as_str())
        );
        assert!(validate_zdr_canary_digest(Some("")).is_err());
        assert!(validate_zdr_canary_digest(Some("00".repeat(32).as_str())).is_err());
        assert!(validate_zdr_canary_digest(Some("sha256:bad")).is_err());
    }

    #[tokio::test]
    async fn nitro_transport_emits_attested_receipt_and_tee_quote_header() {
        use tower::ServiceExt;
        use untethered_protocol::receipt::parse_trust_receipt_v1;

        let addr = "11111111111111111111111111111111";
        let pcr0 = "17".repeat(48);
        let pcr3 = "18".repeat(48);
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://nitro.provider.example",
            "provider": addr,
            "model": "nitro-chat",
            "prices": {
                "input": "1000000",
                "output": "2000000",
                "cacheRead": "400000",
                "cacheWrite": "500000"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "attested-e2ee", "pcr0": pcr0, "pcr3": pcr3 }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let quote_b64 = BASE64.encode(b"synthetic-cose-sign1-quote");
        let quote_sha256 = hex::encode(Sha256::digest(b"synthetic-cose-sign1-quote"));
        let tls_sha256 = "99".repeat(32);

        struct MockNitroTransport {
            attach_evidence: bool,
            evidence: AttestationEvidence,
        }
        impl BuyerTransport for MockNitroTransport {
            fn send<'a>(
                &'a self,
                _method: &'a str,
                _path: &'a str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>
            {
                let attach = self.attach_evidence;
                let ev = self.evidence.clone();
                Box::pin(async move {
                    Ok(UpstreamResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".into(), "application/json".into()),
                            (CUMULATIVE_HEADER.into(), "5".into()),
                        ],
                        body: b"{\"ok\":true}".to_vec(),
                        attestation: attach.then_some(TransportAttestation::Nitro(ev)),
                        verified_trust_receipt: None,
                        verified_tee_quote: None,
                    })
                })
            }
        }

        let ev = AttestationEvidence {
            evidence_hash: quote_sha256.clone(),
            quote_sha256: quote_sha256.clone(),
            tls_peer_key_sha256: tls_sha256.clone(),
            pcr0: pcr0.clone(),
            pcr3: pcr3.clone(),
            quote_base64: Some(quote_b64.clone()),
            timestamp_ms: 1_796_000_000_000,
        };
        let session = RouterSession::new(RouterSessionConfig {
            manifest: manifest.clone(),
            required_tier: "attested-e2ee".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
            channel: "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM".into(),
            manifest_hash: mhash.clone(),
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 20,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet: Arc::new(TestWallet(StdMutex::new(Vec::new()))),
            transport: Arc::new(MockNitroTransport {
                attach_evidence: true,
                evidence: ev.clone(),
            }),
            trust: None,
        })
        .unwrap();

        let token = "c".repeat(32);
        let app = bridge_router(session, &token).unwrap();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/responses")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{\"model\":\"nitro-chat\",\"input\":\"hi\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(TRUST_RECEIPT_TEE_QUOTE_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            quote_b64
        );
        let receipt_b64 = resp
            .headers()
            .get(TRUST_RECEIPT_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        let receipt = parse_trust_receipt_v1(
            std::str::from_utf8(&BASE64URL.decode(receipt_b64).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            receipt.privacy,
            TrustPrivacy::AttestedNitro {
                pcr0,
                pcr3,
                quote_sha256,
                tls_peer_key_sha256: tls_sha256,
            }
        );

        // Missing Nitro transport attestation must fail closed (502) rather than forging receipt.
        let unattested = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "attested-e2ee".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
            channel: "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM".into(),
            manifest_hash: mhash,
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 20,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet: Arc::new(TestWallet(StdMutex::new(Vec::new()))),
            transport: Arc::new(MockNitroTransport {
                attach_evidence: false,
                evidence: ev,
            }),
            trust: None,
        })
        .unwrap();
        let fail_resp = unattested
            .handle_request("POST", "/v1/responses", &[], b"{}")
            .await;
        assert_eq!(fail_resp.status, 502);
        assert!(fail_resp.verified_trust_receipt.is_none());
    }

    #[test]
    fn zde_capture_spki_verifier_records_spki_sha256_only_when_inner_verifies() {
        #[derive(Debug)]
        struct StubInnerVerifier {
            allow: bool,
        }
        impl rustls::client::danger::ServerCertVerifier for StubInnerVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                if self.allow {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                } else {
                    Err(rustls::Error::General("rejected by inner".into()))
                }
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Err(rustls::Error::General("TLS 1.3 is required".into()))
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let cert_der = untethered_nitro::official_root_der().unwrap();
        let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(cert_der).unwrap();
        let expected_sha256 = hex::encode(Sha256::digest(parsed.public_key().raw));
        let cert = rustls::pki_types::CertificateDer::from(cert_der.to_vec());
        let server_name = rustls::pki_types::ServerName::try_from("provider.example").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let provider = Arc::new(untethered_nitro::pq_preferred_crypto_provider());

        let captured_ok = Arc::new(Mutex::new(None));
        let verifier_ok = CaptureSpkiVerifier {
            inner: Arc::new(StubInnerVerifier { allow: true }),
            provider: provider.clone(),
            last_spki_sha256: captured_ok.clone(),
        };
        use rustls::client::danger::ServerCertVerifier;
        verifier_ok
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .unwrap();
        assert_eq!(
            captured_ok.lock().unwrap().as_deref(),
            Some(expected_sha256.as_str())
        );

        let captured_err = Arc::new(Mutex::new(None));
        let verifier_err = CaptureSpkiVerifier {
            inner: Arc::new(StubInnerVerifier { allow: false }),
            provider,
            last_spki_sha256: captured_err.clone(),
        };
        assert!(verifier_err
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .is_err());
        assert!(captured_err.lock().unwrap().is_none());

        // Also ensure ZdeBuyerTransport::new succeeds with extra_ca_cert_path = None
        assert!(ZdeBuyerTransport::new("https://provider.example", None, false).is_ok());
    }

    #[tokio::test]
    async fn bridge_streams_live_tokens_and_falls_back_cleanly_on_404() {
        use tokio::sync::Notify;

        struct DualTransport {
            provider_url: String,
            http: reqwest::Client,
            simulate_legacy_404: AtomicBool,
        }

        impl BuyerTransport for DualTransport {
            fn send<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: Vec<(String, String)>,
                body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, String>> + Send + 'a>>
            {
                let url = format!("{}{}", self.provider_url, path);
                let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
                let http = self.http.clone();
                Box::pin(async move {
                    let mut req = http.request(method, url);
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    let resp = req.body(body).send().await.map_err(|e| e.to_string())?;
                    let status = resp.status().as_u16();
                    let out_headers = resp
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|s| (k.as_str().to_ascii_lowercase(), s.to_string()))
                        })
                        .collect();
                    let bytes = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();
                    Ok(UpstreamResponse {
                        status,
                        headers: out_headers,
                        body: bytes,
                        attestation: Some(TransportAttestation::Zde {
                            tls_peer_key_sha256: None,
                        }),
                        verified_trust_receipt: None,
                        verified_tee_quote: None,
                    })
                })
            }

            fn send_stream<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: Vec<(String, String)>,
                body: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = Result<UpstreamStreamResponse, String>> + Send + 'a>>
            {
                let legacy = self.simulate_legacy_404.load(Ordering::SeqCst);
                let url = format!("{}{}", self.provider_url, path);
                let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
                let http = self.http.clone();
                Box::pin(async move {
                    if legacy {
                        let (_tx, rx) = mpsc::channel(1);
                        return Ok(UpstreamStreamResponse {
                            status: 404,
                            headers: vec![("content-type".into(), "application/json".into())],
                            chunks: rx,
                            attestation: None,
                        });
                    }
                    let mut req = http.request(method, url);
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    let mut resp = req.body(body).send().await.map_err(|e| e.to_string())?;
                    let status = resp.status().as_u16();
                    let out_headers = resp
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|s| (k.as_str().to_ascii_lowercase(), s.to_string()))
                        })
                        .collect();
                    let (tx, rx) = mpsc::channel(32);
                    tokio::spawn(async move {
                        while let Ok(Some(c)) = resp.chunk().await {
                            if tx.send(Ok(c)).await.is_err() {
                                break;
                            }
                        }
                    });
                    Ok(UpstreamStreamResponse {
                        status,
                        headers: out_headers,
                        chunks: rx,
                        attestation: Some(TransportAttestation::Zde {
                            tls_peer_key_sha256: None,
                        }),
                    })
                })
            }
        }

        struct GatedModel {
            gate: Arc<Notify>,
        }
        impl LocalModel for GatedModel {
            fn infer<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<untethered_protocol::InferenceResult, String>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Ok(untethered_protocol::InferenceResult {
                        content: vec![AssistantBlock::Text(TextBlock {
                            block_type: "text".into(),
                            text: "Fallback answer".into(),
                        })],
                        stop_reason: StopReason::EndTurn,
                        stop_sequence: None,
                        usage: TokenUsage {
                            input: 1_000_000,
                            output: 1_000_000,
                            cache_read: 0,
                            cache_write: 0,
                        },
                    })
                })
            }
            fn infer_stream<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<
                Box<
                    dyn Future<
                            Output = Result<mpsc::Receiver<crate::model::ModelStreamEvent>, String>,
                        > + Send
                        + 'a,
                >,
            > {
                let gate = self.gate.clone();
                Box::pin(async move {
                    let (tx, rx) = mpsc::channel(16);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(crate::model::ModelStreamEvent::TextDelta("Alpha".into()))
                            .await;
                        gate.notified().await;
                        let _ = tx
                            .send(crate::model::ModelStreamEvent::TextDelta(" Beta".into()))
                            .await;
                        let _ = tx
                            .send(crate::model::ModelStreamEvent::Done {
                                stop_reason: StopReason::EndTurn,
                                usage: TokenUsage {
                                    input: 1_000_000,
                                    output: 1_000_000,
                                    cache_read: 0,
                                    cache_write: 0,
                                },
                            })
                            .await;
                    });
                    Ok(rx)
                })
            }
            fn count<'a>(
                &'a self,
                _request: &'a untethered_protocol::InferenceRequest,
                _limit: Duration,
            ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
                Box::pin(async { Ok(1) })
            }
        }

        struct TestPayments(StdMutex<u64>);
        impl PaymentAuthorizer for TestPayments {
            fn commit<'a>(
                &'a self,
                intent: &'a SignedIntent,
                amount: u64,
                voucher: &'a Voucher,
            ) -> Pin<Box<dyn Future<Output = Result<(), PaymentError>> + Send + 'a>> {
                let target = parse_u64_decimal(&voucher.cumulative_units).unwrap_or(0);
                let baseline = parse_u64_decimal(&intent.baseline).unwrap_or(0);
                Box::pin(async move {
                    let mut paid = self.0.lock().unwrap();
                    let verdict = judge_increment(IncrementClaim {
                        baseline,
                        max_charge: parse_u64_decimal(&intent.max_charge).unwrap_or(100),
                        amount,
                        cumulative: target,
                        paid: *paid,
                        deposit: 1000,
                    });
                    match verdict {
                        IncrementVerdict::Ok => {
                            *paid = target;
                            Ok(())
                        }
                        IncrementVerdict::Refused { recorded } => {
                            Err(PaymentError::Refused(recorded))
                        }
                    }
                })
            }
        }

        let manifest = decode_manifest(&json!({
            "version": 3,
            "provider": "11111111111111111111111111111111",
            "endpoint": "https://provider.example",
            "model": "local-chat",
            "prices": { "input": "2", "output": "6", "cacheRead": "1", "cacheWrite": "3" },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "a".repeat(64) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let gate = Arc::new(Notify::new());
        let payments = Arc::new(TestPayments(StdMutex::new(0)));
        let provider_svc = ProviderService::new(
            manifest.clone(),
            Arc::new(GatedModel { gate: gate.clone() }),
            payments.clone(),
            None,
        )
        .unwrap();

        let prov_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prov_addr = prov_listener.local_addr().unwrap();
        let prov_task = tokio::spawn(async move {
            let _ = axum::serve(prov_listener, provider_svc.into_axum_router()).await;
        });

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let transport = Arc::new(DualTransport {
            provider_url: format!("http://{prov_addr}"),
            http: reqwest::Client::new(),
            simulate_legacy_404: AtomicBool::new(false),
        });
        let wallet = Arc::new(TestWallet(StdMutex::new(Vec::new())));
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: "11111111111111111111111111111111".into(),
            receipt_network: "devnet".into(),
            program: "11111111111111111111111111111111".into(),
            channel: "11111111111111111111111111111111".into(),
            manifest_hash: mhash,
            provider_evidence_hash: "b".repeat(64),
            starting_cumulative_units: 0,
            max_charge_units: 100,
            payment_mode: TrustPaymentMode::EphemeralRingsChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet,
            transport: transport.clone(),
            trust: None,
        })
        .unwrap();

        let bridge_app = bridge_router(session, "secret-bridge-token-0123456789abcdef").unwrap();
        let br_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let br_addr = br_listener.local_addr().unwrap();
        let br_task = tokio::spawn(async move {
            let _ = axum::serve(br_listener, bridge_app).await;
        });

        let client = reqwest::Client::new();

        // 1) Live streaming via /v1/router/stream (Alpha arrives BEFORE Beta is produced, quote is stripped & settled!)
        let mut resp = client
            .post(format!("http://{br_addr}/v1/chat/completions"))
            .header(
                "authorization",
                "Bearer secret-bridge-token-0123456789abcdef",
            )
            .json(&json!({
                "model": "local-chat",
                "stream": true,
                "messages": [{ "role": "user", "content": "stream test" }],
                "max_tokens": 1_000_000
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(
            resp.headers().get(TRUST_RECEIPT_HEADER).is_some(),
            "streaming bridge response must emit x-middle-trust-receipt header"
        );
        let mut acc = String::new();
        let mut released = false;
        while let Some(chunk) = resp.chunk().await.unwrap() {
            acc.push_str(&String::from_utf8_lossy(&chunk));
            if !released && acc.contains("Alpha") {
                assert!(!acc.contains("Beta"));
                released = true;
                gate.notify_one();
            }
        }
        assert!(released);
        assert!(acc.contains("Beta"));
        assert!(acc.contains("data: [DONE]"));
        // Internal provider quote frame MUST be stripped before reaching clients!
        assert!(!acc.contains("router.quote"));

        // Give the background post-stream /v1/router/release ack a brief moment to settle
        for _ in 0..20 {
            if *payments.0.lock().unwrap() == 8 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*payments.0.lock().unwrap(), 8);

        // 2) Legacy provider fallback: simulate 404 on /v1/router/stream -> seamlessly uses start/release!
        transport.simulate_legacy_404.store(true, Ordering::SeqCst);
        let fallback_resp = client
            .post(format!("http://{br_addr}/v1/chat/completions"))
            .header(
                "authorization",
                "Bearer secret-bridge-token-0123456789abcdef",
            )
            .json(&json!({
                "model": "local-chat",
                "stream": true,
                "messages": [{ "role": "user", "content": "fallback test" }],
                "max_tokens": 1_000_000
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(fallback_resp.status(), reqwest::StatusCode::OK);
        let fallback_text = fallback_resp.text().await.unwrap();
        assert!(fallback_text.contains("Fallback answer"));

        prov_task.abort();
        br_task.abort();
    }

    #[tokio::test]
    async fn bridge_handles_5mib_chat_request_and_rejects_above_8mib() {
        use tower::ServiceExt;

        let addr = "11111111111111111111111111111111";
        let manifest = decode_manifest(&json!({
            "version": 3,
            "endpoint": "https://provider.example",
            "provider": addr,
            "model": "local-chat",
            "prices": {
                "input": "2",
                "output": "6",
                "cacheRead": "1",
                "cacheWrite": "3"
            },
            "minimumCharge": "5",
            "privacy": { "tier": "zde", "policyHash": "12".repeat(32) }
        }))
        .unwrap();
        let mhash = hex::encode(hash_manifest(&manifest).unwrap());
        let payments = Arc::new(MemPayments(Mutex::new(0)));
        let model = Arc::new(EchoModel(TokenUsage {
            input: 1_000_000,
            output: 1_000_000,
            cache_read: 0,
            cache_write: 0,
        }));
        let service =
            ProviderService::new(manifest.clone(), model, payments.clone(), None).unwrap();
        let wallet = Arc::new(TestWallet(StdMutex::new(Vec::new())));
        let session = RouterSession::new(RouterSessionConfig {
            manifest,
            required_tier: "zde".into(),
            network: addr.into(),
            receipt_network: "devnet".into(),
            program: addr.into(),
            channel: addr.into(),
            manifest_hash: mhash,
            provider_evidence_hash: "aa".repeat(32),
            starting_cumulative_units: 0,
            max_charge_units: 100,
            payment_mode: TrustPaymentMode::DirectChannel,
            zdr_canary_image_digest: None,
            receipt_log: None,
            wallet: wallet.clone(),
            transport: Arc::new(InProcessProviderTransport(service)),
            trust: None,
        })
        .unwrap();
        let token = "b".repeat(32);
        let app = bridge_router(session, &token).unwrap();

        let large_chat_body = serde_json::to_vec(&json!({
            "model": "local-chat",
            "messages": [{ "role": "user", "content": "a".repeat(5 * 1024 * 1024) }],
            "max_tokens": 1_000_000
        }))
        .unwrap();
        assert!(large_chat_body.len() > 5 * 1024 * 1024);

        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(large_chat_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let ok_json: Value = serde_json::from_slice(&ok_bytes).unwrap();
        assert_eq!(ok_json["choices"][0]["message"]["content"], "Rust answered");
        assert_eq!(*wallet.0.lock().unwrap(), vec![5, 8]);
        assert_eq!(*payments.0.lock().unwrap(), 8);

        let oversized = vec![b' '; 8 * 1024 * 1024 + 1];
        let rejected = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(*wallet.0.lock().unwrap(), vec![5, 8]);
        assert_eq!(*payments.0.lock().unwrap(), 8);
    }

    #[tokio::test]
    async fn proximus_attested_transport_verifies_receipt_and_pins_direct_tls_spki() {
        use ed25519_dalek::Signer;
        use sha2::Sha512;

        // 1. Generate self-signed cert for gpu-01.proximus.sh and derive its DER SPKI SHA-256.
        let cert_key =
            rcgen::generate_simple_self_signed(vec!["gpu-01.proximus.sh".into()]).unwrap();
        let cert_der = cert_key.cert.der().to_vec();
        let cert_pem = cert_key.cert.pem();
        let key_der = cert_key.signing_key.serialize_der();
        let (_, parsed_x509) =
            x509_parser::certificate::X509Certificate::from_der(&cert_der).unwrap();
        let spki_sha256 = hex::encode(Sha256::digest(parsed_x509.public_key().raw));

        let tmp_cert = std::env::temp_dir().join(format!("prox-tee-test-{}.pem", Uuid::new_v4()));
        std::fs::write(&tmp_cert, &cert_pem).unwrap();

        // 2. Start direct TLS 1.3 guest server returning 200 OK.
        let server_provider = Arc::new(untethered_nitro::pq_preferred_crypto_provider());
        let server_tls = rustls::ServerConfig::builder_with_provider(server_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let guest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_addr = guest_listener.local_addr().unwrap();
        let guest_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = guest_listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(stream).await else {
                        return;
                    };
                    let app = Router::new().route(
                        "/v1/models",
                        axum::routing::get(|| async { r#"{"object":"list","data":[]}"# }),
                    );
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let svc = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        // 3. Start mock Proximus attestation API returning fresh signed proximus-tee-v1 receipt.
        let verifier_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let verifier_hex = hex::encode(verifier_sk.verifying_key().to_bytes());
        let workspace_id = "25ef0ec9-2d85-483d-8a07-76a8e0fdff6c".to_string();
        let assignment_id = "23ec13d9-5bd2-4bba-a359-a45178cccbf9".to_string();
        let measurement = "ab".repeat(48);
        let image_digest = format!("sha256:{}", "33".repeat(32));
        let manifest_sha256 = "44".repeat(32);

        let policy = ProximusTeePolicy {
            workspace_id: workspace_id.clone(),
            assignment_id: assignment_id.clone(),
            hostname: "gpu-01.proximus.sh".into(),
            image_digest: image_digest.clone(),
            manifest_sha256: manifest_sha256.clone(),
            cpu: ProximusTeeCpu::SevSnp,
            measurement: measurement.clone(),
            tls_spki_sha256: spki_sha256.clone(),
            verifier_ed25519: verifier_hex.clone(),
        };

        let policy_for_mock = policy.clone();
        let attest_app = Router::new().route(
            "/v1/compute/assignments/{id}/attestation",
            axum::routing::post(move |axum::Json(req): axum::Json<Value>| {
                let p = policy_for_mock.clone();
                let sk = SigningKey::from_bytes(&[0x77u8; 32]);
                async move {
                    let nonce = req["nonce"].as_str().unwrap().to_string();
                    let server_nonce = "99".repeat(32);
                    let verified_at = unix_now_ms();
                    let expires_ms = verified_at + 300_000;
                    let valid_ms = verified_at + 60_000;
                    let fmt_iso_ms = |ms: u64| -> String {
                        let secs = ms / 1000;
                        let rem_ms = ms % 1000;
                        let days = (secs / 86_400) as i64;
                        let tod = secs % 86_400;
                        let h = tod / 3_600;
                        let m = (tod % 3_600) / 60;
                        let s = tod % 60;
                        let z = days + 719_468;
                        let era = z.div_euclid(146_097);
                        let doe = (z - era * 146_097) as u64;
                        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
                        let y = (yoe as i64) + era * 400;
                        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
                        let mp = (5 * doy + 2) / 153;
                        let d = doy - (153 * mp + 2) / 5 + 1;
                        let mo = if mp < 10 { mp + 3 } else { mp - 9 };
                        let yr = y + i64::from(mo <= 2);
                        format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{rem_ms:03}Z")
                    };
                    let expires_at = fmt_iso_ms(expires_ms);
                    let valid_until = fmt_iso_ms(valid_ms);
                    let report_json = serde_json::to_vec(&json!([
                        "proximus-tee-v1",
                        p.workspace_id,
                        p.assignment_id,
                        nonce,
                        server_nonce,
                        p.hostname,
                        p.tls_spki_sha256,
                        p.image_digest,
                        p.manifest_sha256,
                        p.cpu.as_str(),
                        p.measurement,
                        p.verifier_ed25519,
                        expires_at,
                    ]))
                    .unwrap();
                    let report_bytes: [u8; 64] = Sha512::digest(&report_json).into();
                    let report_hex = hex::encode(report_bytes);
                    let gpu_nonce = hex::encode(Sha256::digest(report_bytes));
                    let mut cpu_raw = vec![0u8; 256];
                    cpu_raw[80..144].copy_from_slice(&report_bytes);
                    cpu_raw[144..192].copy_from_slice(&hex::decode(&p.measurement).unwrap());
                    let gpu_raw = b"gpu-cc-ok".to_vec();
                    let cpu_b64 = BASE64.encode(&cpu_raw);
                    let gpu_b64 = BASE64.encode(&gpu_raw);
                    let verdict = serde_json::to_vec(&json!([
                        "proximus-tee-v1",
                        report_hex,
                        gpu_nonce,
                        verified_at,
                        hex::encode(Sha256::digest(&cpu_raw)),
                        hex::encode(Sha256::digest(&gpu_raw)),
                        true,
                        false,
                        true,
                        false,
                    ]))
                    .unwrap();
                    let sig_b64 = BASE64.encode(sk.sign(&verdict).to_bytes());
                    axum::Json(json!({
                        "ok": true,
                        "data": {
                            "challenge": {
                                "version": "proximus-tee-v1",
                                "workspace_id": p.workspace_id,
                                "assignment_id": p.assignment_id,
                                "nonce": nonce,
                                "server_nonce": server_nonce,
                                "hostname": p.hostname,
                                "tls_spki_sha256": p.tls_spki_sha256,
                                "image_digest": p.image_digest,
                                "manifest_sha256": p.manifest_sha256,
                                "cpu": p.cpu.as_str(),
                                "measurement": p.measurement,
                                "verifier_ed25519": p.verifier_ed25519,
                                "expires_at": expires_at,
                                "report_data": report_hex,
                                "gpu_nonce": gpu_nonce,
                            },
                            "evidence": {
                                "verified_at": verified_at,
                                "cpu_quote": cpu_b64,
                                "gpu_evidence": gpu_b64,
                                "gpu_cc": true,
                                "debug": false,
                                "tls_in_guest": true,
                                "operator_access": false,
                                "signature": sig_b64,
                            },
                            "valid_until": valid_until,
                        }
                    }))
                }
            }),
        );
        let attest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let attest_addr = attest_listener.local_addr().unwrap();
        let attest_task = tokio::spawn(async move {
            let _ = axum::serve(attest_listener, attest_app).await;
        });

        let endpoint = format!("https://gpu-01.proximus.sh:{}", guest_addr.port());
        let transport = ProximusAttestedBuyerTransport::new(
            &endpoint,
            policy.clone(),
            &format!("http://{attest_addr}"),
            "prox_live_test_key".into(),
            Some(tmp_cert.to_str().unwrap()),
            true,
            Some(guest_addr),
        )
        .unwrap();

        let resp = transport
            .send("GET", "/v1/models", vec![], vec![])
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        match resp.attestation {
            Some(TransportAttestation::Proximus(ev)) => {
                assert_eq!(ev.tls_spki_sha256, spki_sha256);
                assert_eq!(ev.measurement, measurement);
            }
            other => panic!("expected Proximus attestation, got {other:?}"),
        }

        // Wrong SPKI pin must fail TLS handshake (even when cert is trusted by CA!)
        let mut wrong_pin_policy = policy.clone();
        wrong_pin_policy.tls_spki_sha256 = "ff".repeat(32);
        let bad_transport = ProximusAttestedBuyerTransport::new(
            &endpoint,
            wrong_pin_policy,
            &format!("http://{attest_addr}"),
            "prox_live_test_key".into(),
            Some(tmp_cert.to_str().unwrap()),
            true,
            Some(guest_addr),
        )
        .unwrap();
        assert!(bad_transport
            .send("GET", "/v1/models", vec![], vec![])
            .await
            .is_err());

        guest_task.abort();
        attest_task.abort();
        let _ = std::fs::remove_file(&tmp_cert);
    }
}
