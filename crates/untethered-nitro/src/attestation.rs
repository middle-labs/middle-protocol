use std::collections::HashMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use untethered_protocol::parse_solana_address;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::{FromDer, ParsedExtension};

use crate::cbor::{decode_strict, encode_cose_sig_structure, CborValue};

pub const AWS_NITRO_ROOT_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

const AWS_NITRO_ROOT_PEM: &[u8] = include_bytes!("../../../offchain/tee-nitro-root.pem");
const QUOTE_FRESHNESS_MS: i128 = 120_000;
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

#[derive(Debug, Error)]
pub enum NitroError {
    #[error("{0}")]
    Rejected(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentContext {
    pub network: String,
    pub program: String,
    pub provider: String,
    pub manifest_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrExpectations {
    pub pcr0: [u8; 48],
    pub pcr3: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationEvidence {
    pub evidence_hash: String,
    pub quote_sha256: String,
    pub tls_peer_key_sha256: String,
    pub pcr0: String,
    pub pcr3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote_base64: Option<String>,
    pub timestamp_ms: i64,
}

pub fn decode_pcr(value: &str) -> Result<[u8; 48], NitroError> {
    if value.len() != 96 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NitroError::Rejected("invalid PCR".into()));
    }
    let decoded = hex::decode(value).map_err(|_| NitroError::Rejected("invalid PCR".into()))?;
    let mut out = [0u8; 48];
    out.copy_from_slice(&decoded);
    if out == [0u8; 48] {
        return Err(NitroError::Rejected("debug PCR forbidden".into()));
    }
    Ok(out)
}

/// Computes `SHA-256("untethered-router/nitro/http-v2\0" || network || program || provider || manifestHash)`.
pub fn deployment_binding(ctx: &DeploymentContext) -> Result<[u8; 32], NitroError> {
    if ctx.manifest_hash.len() != 64
        || !ctx
            .manifest_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(NitroError::Rejected("invalid manifest hash".into()));
    }
    let net = parse_solana_address(&ctx.network)
        .map_err(|_| NitroError::Rejected("invalid network address".into()))?;
    let prog = parse_solana_address(&ctx.program)
        .map_err(|_| NitroError::Rejected("invalid program address".into()))?;
    let prov = parse_solana_address(&ctx.provider)
        .map_err(|_| NitroError::Rejected("invalid provider address".into()))?;
    let mhash = hex::decode(&ctx.manifest_hash)
        .map_err(|_| NitroError::Rejected("invalid manifest hash".into()))?;

    let mut hasher = Sha256::new();
    hasher.update(b"untethered-router/nitro/http-v2\0");
    hasher.update(net);
    hasher.update(prog);
    hasher.update(prov);
    hasher.update(mhash);
    Ok(hasher.finalize().into())
}

pub fn official_root_der() -> Result<&'static [u8], NitroError> {
    static ROOT_DER: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    let cached = ROOT_DER.get_or_init(|| {
        let mut cursor = std::io::Cursor::new(AWS_NITRO_ROOT_PEM);
        let cert = rustls_pemfile::certs(&mut cursor)
            .next()
            .ok_or_else(|| "missing AWS Nitro root certificate".to_string())?
            .map_err(|e| format!("invalid AWS Nitro root PEM: {e}"))?;
        let fingerprint = hex::encode(Sha256::digest(cert.as_ref()));
        if fingerprint != AWS_NITRO_ROOT_SHA256 {
            return Err("AWS Nitro root mismatch".to_string());
        }
        Ok(cert.as_ref().to_vec())
    });
    match cached {
        Ok(der) => Ok(der.as_slice()),
        Err(msg) => Err(NitroError::Rejected(msg.clone())),
    }
}

fn parse_cert_der<'a>(der: &'a [u8]) -> Result<X509Certificate<'a>, NitroError> {
    if der.is_empty() || der.len() > 2048 {
        return Err(NitroError::Rejected(
            "invalid Nitro certificate length".into(),
        ));
    }
    let (rem, cert) = X509Certificate::from_der(der)
        .map_err(|_| NitroError::Rejected("invalid X.509 certificate".into()))?;
    if !rem.is_empty() {
        return Err(NitroError::Rejected(
            "trailing X.509 certificate data".into(),
        ));
    }
    Ok(cert)
}

fn check_validity(cert: &X509Certificate<'_>, now_secs: i64) -> Result<(), NitroError> {
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now_secs < not_before || now_secs > not_after {
        return Err(NitroError::Rejected(
            "Nitro certificate expired or not yet valid".into(),
        ));
    }
    Ok(())
}

fn check_critical_extensions(cert: &X509Certificate<'_>) -> Result<(), NitroError> {
    for ext in cert.extensions() {
        if !ext.critical {
            continue;
        }
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(_)
            | ParsedExtension::KeyUsage(_)
            | ParsedExtension::SubjectKeyIdentifier(_)
            | ParsedExtension::AuthorityKeyIdentifier(_)
            | ParsedExtension::ExtendedKeyUsage(_) => {}
            _ => {
                return Err(NitroError::Rejected(
                    "unsupported critical X.509 extension".into(),
                ));
            }
        }
    }
    Ok(())
}

fn verify_cert_signed_by(
    subject: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), NitroError> {
    if subject.signature_algorithm != subject.tbs_certificate.signature {
        return Err(NitroError::Rejected(
            "certificate signature algorithm mismatch".into(),
        ));
    }
    if subject.signature_value.unused_bits != 0 {
        return Err(NitroError::Rejected(
            "invalid certificate signature bitstring".into(),
        ));
    }
    let spki = issuer.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    if alg_oid != OID_EC_PUBLIC_KEY {
        return Err(NitroError::Rejected(
            "unsupported issuer key algorithm".into(),
        ));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string())
        .ok_or_else(|| NitroError::Rejected("missing issuer EC curve OID".into()))?;

    let sig_alg_oid = subject.signature_algorithm.algorithm.to_id_string();
    let tbs = subject.tbs_certificate.as_ref();
    let sig_bytes = subject.signature_value.as_ref();
    let key_bytes = spki.subject_public_key.as_ref();

    match curve_oid.as_str() {
        OID_SECP384R1 => {
            if sig_alg_oid != OID_ECDSA_WITH_SHA384 {
                return Err(NitroError::Rejected(
                    "unsupported certificate signature algorithm for P-384".into(),
                ));
            }
            let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| NitroError::Rejected("invalid P-384 issuer public key".into()))?;
            let sig = P384Signature::from_der(sig_bytes)
                .map_err(|_| NitroError::Rejected("invalid P-384 DER signature".into()))?;
            vk.verify(tbs, &sig)
                .map_err(|_| NitroError::Rejected("certificate chain signature mismatch".into()))
        }
        OID_SECP256R1 => {
            if sig_alg_oid != OID_ECDSA_WITH_SHA256 {
                return Err(NitroError::Rejected(
                    "unsupported certificate signature algorithm for P-256".into(),
                ));
            }
            let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| NitroError::Rejected("invalid P-256 issuer public key".into()))?;
            let sig = P256Signature::from_der(sig_bytes)
                .map_err(|_| NitroError::Rejected("invalid P-256 DER signature".into()))?;
            vk.verify(tbs, &sig)
                .map_err(|_| NitroError::Rejected("certificate chain signature mismatch".into()))
        }
        _ => Err(NitroError::Rejected("unsupported issuer EC curve".into())),
    }
}

fn verify_cert_chain(
    leaf_der: &[u8],
    bundle_ders: &[&[u8]],
    root_der: &[u8],
    now_secs: i64,
) -> Result<(), NitroError> {
    if leaf_der == root_der {
        return Err(NitroError::Rejected(
            "Nitro signer must be an end-entity certificate".into(),
        ));
    }
    let leaf = parse_cert_der(leaf_der)?;
    let root = parse_cert_der(root_der)?;
    check_validity(&leaf, now_secs)?;
    check_validity(&root, now_secs)?;
    check_critical_extensions(&leaf)?;
    check_critical_extensions(&root)?;

    // Check leaf BasicConstraints (ca == false) and KeyUsage (digital_signature == true).
    let leaf_bc = leaf
        .basic_constraints()
        .map_err(|_| NitroError::Rejected("invalid leaf BasicConstraints".into()))?
        .ok_or_else(|| NitroError::Rejected("missing leaf BasicConstraints".into()))?;
    if leaf_bc.value.ca {
        return Err(NitroError::Rejected(
            "Nitro signer must be an end-entity certificate".into(),
        ));
    }
    let leaf_ku = leaf
        .key_usage()
        .map_err(|_| NitroError::Rejected("invalid leaf KeyUsage".into()))?
        .ok_or_else(|| NitroError::Rejected("missing leaf KeyUsage".into()))?;
    if !leaf_ku.value.digital_signature() {
        return Err(NitroError::Rejected("Nitro signer cannot sign data".into()));
    }

    let mut intermediates: Vec<X509Certificate<'_>> = Vec::new();
    for der in bundle_ders {
        if *der == root_der {
            continue;
        }
        intermediates.push(parse_cert_der(der)?);
    }

    // Walk up from leaf to root, enforcing RFC 5280 pathLenConstraint and CA extensions.
    let mut current = leaf;
    let mut used = vec![false; intermediates.len()];
    let mut intermediate_depth: u32 = 0;
    for _ in 0..=intermediates.len() {
        if current.issuer() == root.subject() && verify_cert_signed_by(&current, &root).is_ok() {
            return Ok(());
        }
        let mut advanced = false;
        for (idx, candidate) in intermediates.iter().enumerate() {
            if used[idx] {
                continue;
            }
            if current.issuer() != candidate.subject() {
                continue;
            }
            if check_validity(candidate, now_secs).is_err()
                || check_critical_extensions(candidate).is_err()
            {
                continue;
            }
            let Ok(Some(bc)) = candidate.basic_constraints() else {
                continue;
            };
            if !bc.value.ca {
                continue;
            }
            if let Some(max_len) = bc.value.path_len_constraint {
                if intermediate_depth > max_len {
                    continue;
                }
            }
            let Ok(Some(ku)) = candidate.key_usage() else {
                continue;
            };
            if !ku.value.key_cert_sign() {
                continue;
            }
            if verify_cert_signed_by(&current, candidate).is_ok() {
                used[idx] = true;
                if candidate.issuer() != candidate.subject() {
                    intermediate_depth = intermediate_depth.saturating_add(1);
                }
                current = candidate.clone();
                advanced = true;
                break;
            }
        }
        if !advanced {
            break;
        }
    }
    Err(NitroError::Rejected(
        "Nitro certificate chain could not be verified to AWS root".into(),
    ))
}

fn verify_cose_signature(
    document: &[u8],
    root_der: &[u8],
    now_secs: i64,
) -> Result<CborValue, NitroError> {
    let mut envelope = decode_strict(document)?;
    if let CborValue::Tag(18, inner) = envelope {
        envelope = *inner;
    }
    let items = envelope
        .as_array()
        .filter(|a| a.len() == 4)
        .ok_or_else(|| NitroError::Rejected("invalid COSE envelope".into()))?;

    let protected = items[0]
        .as_bytes()
        .ok_or_else(|| NitroError::Rejected("invalid Nitro COSE signature headers".into()))?;
    let unprotected_ok = items[1].as_map().is_some_and(|m| m.is_empty());
    let payload = items[2]
        .as_bytes()
        .ok_or_else(|| NitroError::Rejected("invalid Nitro COSE signature headers".into()))?;
    let signature = items[3]
        .as_bytes()
        .filter(|s| s.len() == 96)
        .ok_or_else(|| NitroError::Rejected("invalid Nitro COSE signature headers".into()))?;
    if !unprotected_ok {
        return Err(NitroError::Rejected(
            "invalid Nitro COSE signature headers".into(),
        ));
    }

    let alg_map = decode_strict(protected)?;
    let alg_entries = alg_map
        .as_map()
        .filter(|m| m.len() == 1)
        .ok_or_else(|| NitroError::Rejected("invalid Nitro COSE signing algorithm".into()))?;
    if alg_entries[0].0 != CborValue::Unsigned(1) || alg_entries[0].1 != CborValue::Negative(-35) {
        return Err(NitroError::Rejected(
            "invalid Nitro COSE signing algorithm".into(),
        ));
    }

    let fields = decode_strict(payload)?;
    if fields.as_map().is_none() {
        return Err(NitroError::Rejected(
            "invalid Nitro attestation document".into(),
        ));
    }
    let leaf_der = fields
        .map_get_text("certificate")
        .and_then(CborValue::as_bytes)
        .filter(|b| !b.is_empty() && b.len() <= 1024)
        .ok_or_else(|| NitroError::Rejected("invalid Nitro certificate length".into()))?;
    let bundle_arr = fields
        .map_get_text("cabundle")
        .and_then(CborValue::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 10)
        .ok_or_else(|| NitroError::Rejected("invalid Nitro CA bundle".into()))?;
    let mut bundle_ders = Vec::with_capacity(bundle_arr.len());
    for entry in bundle_arr {
        let der = entry
            .as_bytes()
            .filter(|b| !b.is_empty() && b.len() <= 1024)
            .ok_or_else(|| NitroError::Rejected("invalid Nitro certificate length".into()))?;
        bundle_ders.push(der);
    }

    verify_cert_chain(leaf_der, &bundle_ders, root_der, now_secs)?;

    // Verify leaf key is SECP384R1 and verify ES384 COSE_Sign1 signature.
    let leaf = parse_cert_der(leaf_der)?;
    let spki = leaf.public_key();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string())
        .unwrap_or_default();
    if spki.algorithm.algorithm.to_id_string() != OID_EC_PUBLIC_KEY || curve_oid != OID_SECP384R1 {
        return Err(NitroError::Rejected(
            "invalid Nitro signing key type".into(),
        ));
    }
    let verifying_key = P384VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_ref())
        .map_err(|_| NitroError::Rejected("invalid Nitro signing key type".into()))?;
    let cose_sig = P384Signature::from_slice(signature)
        .map_err(|_| NitroError::Rejected("invalid Nitro COSE signature".into()))?;
    let sig_structure = encode_cose_sig_structure(protected, payload);
    verifying_key
        .verify(&sig_structure, &cose_sig)
        .map_err(|_| NitroError::Rejected("Nitro COSE signature verification failed".into()))?;

    Ok(fields)
}

/// Verifies a signed AWS Nitro attestation document bound to `nonce`, `expected_context`,
/// `pcrs` (PCR0 & PCR3), and the peer TLS SPKI DER `tls_key`.
pub fn verify_bound_evidence(
    document: &[u8],
    nonce: &[u8],
    expected_context: &[u8; 32],
    pcrs: &PcrExpectations,
    tls_key: &[u8],
    root_der: &[u8],
    now_ms: i64,
) -> Result<AttestationEvidence, NitroError> {
    if pcrs.pcr0 == [0u8; 48] || pcrs.pcr3 == [0u8; 48] {
        return Err(NitroError::Rejected("debug PCR forbidden".into()));
    }
    let fields = verify_cose_signature(document, root_der, now_ms / 1000)?;

    let timestamp = fields
        .map_get_text("timestamp")
        .and_then(CborValue::as_i128)
        .ok_or_else(|| NitroError::Rejected("stale Nitro attestation".into()))?;
    if (timestamp - i128::from(now_ms)).abs() > QUOTE_FRESHNESS_MS {
        return Err(NitroError::Rejected("stale Nitro attestation".into()));
    }
    let timestamp_ms = i64::try_from(timestamp)
        .map_err(|_| NitroError::Rejected("stale Nitro attestation".into()))?;

    if fields.map_get_text("digest").and_then(CborValue::as_text) != Some("SHA384") {
        return Err(NitroError::Rejected("invalid Nitro PCRs".into()));
    }
    let registers = fields
        .map_get_text("pcrs")
        .and_then(CborValue::as_map)
        .ok_or_else(|| NitroError::Rejected("invalid Nitro PCRs".into()))?;

    let mut pcr_map: HashMap<u64, &[u8]> = HashMap::with_capacity(registers.len());
    for (k, v) in registers {
        let CborValue::Unsigned(idx) = k else {
            return Err(NitroError::Rejected("invalid Nitro PCRs".into()));
        };
        if *idx > 31 {
            return Err(NitroError::Rejected("invalid Nitro PCRs".into()));
        }
        let val = v
            .as_bytes()
            .ok_or_else(|| NitroError::Rejected("invalid Nitro PCRs".into()))?;
        pcr_map.insert(*idx, val);
    }
    if pcr_map.get(&0).copied() != Some(pcrs.pcr0.as_slice())
        || pcr_map.get(&3).copied() != Some(pcrs.pcr3.as_slice())
    {
        return Err(NitroError::Rejected("Nitro PCR mismatch".into()));
    }

    if fields.map_get_text("nonce").and_then(CborValue::as_bytes) != Some(nonce)
        || fields
            .map_get_text("user_data")
            .and_then(CborValue::as_bytes)
            != Some(expected_context.as_slice())
    {
        return Err(NitroError::Rejected("Nitro challenge mismatch".into()));
    }
    if fields
        .map_get_text("public_key")
        .and_then(CborValue::as_bytes)
        != Some(tls_key)
    {
        return Err(NitroError::Rejected("Nitro TLS key mismatch".into()));
    }

    let quote_sha256 = hex::encode(Sha256::digest(document));
    let tls_peer_key_sha256 = hex::encode(Sha256::digest(tls_key));
    Ok(AttestationEvidence {
        evidence_hash: quote_sha256.clone(),
        quote_sha256,
        tls_peer_key_sha256,
        pcr0: hex::encode(pcrs.pcr0),
        pcr3: hex::encode(pcrs.pcr3),
        quote_base64: Some(BASE64.encode(document)),
        timestamp_ms,
    })
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::cbor::encode;
    use ecdsa::signature::Signer;
    use p384::ecdsa::SigningKey as P384SigningKey;
    use p384::pkcs8::DecodePrivateKey;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    };

    pub struct SyntheticNitroCa {
        pub root_der: Vec<u8>,
        pub leaf_der: Vec<u8>,
        pub leaf_signing_key: P384SigningKey,
    }

    impl SyntheticNitroCa {
        pub fn generate() -> Self {
            let root_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut root_params = CertificateParams::default();
            root_params
                .distinguished_name
                .push(DnType::CommonName, "Synthetic Nitro Root");
            root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            root_params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
            ];
            let root_cert = root_params.self_signed(&root_kp).unwrap();
            let root_issuer = Issuer::new(root_params, root_kp);

            let leaf_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut leaf_params = CertificateParams::default();
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, "Synthetic Nitro Attester");
            leaf_params.is_ca = IsCa::ExplicitNoCa;
            leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let leaf_cert = leaf_params.signed_by(&leaf_kp, &root_issuer).unwrap();

            let leaf_signing_key =
                P384SigningKey::from_pkcs8_der(leaf_kp.serialized_der()).unwrap();
            Self {
                root_der: root_cert.der().as_ref().to_vec(),
                leaf_der: leaf_cert.der().as_ref().to_vec(),
                leaf_signing_key,
            }
        }

        pub fn sign_document(
            &self,
            timestamp_ms: i64,
            pcrs: &PcrExpectations,
            user_data: &[u8],
            nonce: &[u8],
            public_key: &[u8],
        ) -> Vec<u8> {
            let fields = CborValue::Map(vec![
                (
                    CborValue::Text("timestamp".into()),
                    CborValue::Unsigned(timestamp_ms as u64),
                ),
                (
                    CborValue::Text("digest".into()),
                    CborValue::Text("SHA384".into()),
                ),
                (
                    CborValue::Text("pcrs".into()),
                    CborValue::Map(vec![
                        (CborValue::Unsigned(0), CborValue::Bytes(pcrs.pcr0.to_vec())),
                        (CborValue::Unsigned(3), CborValue::Bytes(pcrs.pcr3.to_vec())),
                    ]),
                ),
                (
                    CborValue::Text("user_data".into()),
                    CborValue::Bytes(user_data.to_vec()),
                ),
                (
                    CborValue::Text("nonce".into()),
                    CborValue::Bytes(nonce.to_vec()),
                ),
                (
                    CborValue::Text("public_key".into()),
                    CborValue::Bytes(public_key.to_vec()),
                ),
                (
                    CborValue::Text("certificate".into()),
                    CborValue::Bytes(self.leaf_der.clone()),
                ),
                (
                    CborValue::Text("cabundle".into()),
                    CborValue::Array(vec![CborValue::Bytes(self.root_der.clone())]),
                ),
            ]);
            let protected = encode(&CborValue::Map(vec![(
                CborValue::Unsigned(1),
                CborValue::Negative(-35),
            )]));
            let payload = encode(&fields);
            let sig_structure = encode_cose_sig_structure(&protected, &payload);
            let sig: P384Signature = self.leaf_signing_key.sign(&sig_structure);
            let doc = CborValue::Tag(
                18,
                Box::new(CborValue::Array(vec![
                    CborValue::Bytes(protected),
                    CborValue::Map(vec![]),
                    CborValue::Bytes(payload),
                    CborValue::Bytes(sig.to_bytes().to_vec()),
                ])),
            );
            encode(&doc)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::SyntheticNitroCa;
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    #[test]
    fn official_aws_nitro_root_matches_pinned_sha256() {
        let der = official_root_der().unwrap();
        assert_eq!(hex::encode(Sha256::digest(der)), AWS_NITRO_ROOT_SHA256);
    }

    #[test]
    fn verifies_valid_document_and_rejects_tampered_fields() {
        let ca = SyntheticNitroCa::generate();
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let nonce = [42u8; 32];
        let tls_key = b"fake-spki-der-bytes";
        let now = now_ms();

        let doc = ca.sign_document(now, &pcrs, &binding, &nonce, tls_key);
        let ev = verify_bound_evidence(&doc, &nonce, &binding, &pcrs, tls_key, &ca.root_der, now)
            .unwrap();
        assert_eq!(ev.timestamp_ms, now);
        assert_eq!(ev.evidence_hash.len(), 64);

        // Wrong TLS key
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &pcrs,
            b"other-key",
            &ca.root_der,
            now
        )
        .is_err());

        // Stale timestamp
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &pcrs,
            tls_key,
            &ca.root_der,
            now + 121_000
        )
        .is_err());

        // Wrong PCR3
        let wrong_pcrs = PcrExpectations {
            pcr0: pcrs.pcr0,
            pcr3: [b'W'; 48],
        };
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &wrong_pcrs,
            tls_key,
            &ca.root_der,
            now
        )
        .is_err());
    }

    #[test]
    fn pcr_and_tls_spki_mismatch_rejected() {
        let ca = SyntheticNitroCa::generate();
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let nonce = [7u8; 32];
        let tls_key = b"fake-spki-der-bytes-pcr-test";
        let now = now_ms();

        let doc = ca.sign_document(now, &pcrs, &binding, &nonce, tls_key);
        let ev = verify_bound_evidence(&doc, &nonce, &binding, &pcrs, tls_key, &ca.root_der, now)
            .unwrap();
        assert_eq!(ev.quote_sha256, ev.evidence_hash);
        assert_eq!(ev.quote_sha256, hex::encode(Sha256::digest(&doc)));
        assert_eq!(ev.tls_peer_key_sha256, hex::encode(Sha256::digest(tls_key)));
        assert_eq!(ev.pcr0, hex::encode(pcrs.pcr0));
        assert_eq!(ev.pcr3, hex::encode(pcrs.pcr3));
        assert_eq!(
            BASE64.decode(ev.quote_base64.as_deref().unwrap()).unwrap(),
            doc
        );

        let wrong_pcr0 = PcrExpectations {
            pcr0: [b'X'; 48],
            pcr3: pcrs.pcr3,
        };
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &wrong_pcr0,
            tls_key,
            &ca.root_der,
            now
        )
        .is_err());

        let wrong_pcr3 = PcrExpectations {
            pcr0: pcrs.pcr0,
            pcr3: [b'Y'; 48],
        };
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &wrong_pcr3,
            tls_key,
            &ca.root_der,
            now
        )
        .is_err());

        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &binding,
            &pcrs,
            b"wrong-spki-key",
            &ca.root_der,
            now
        )
        .is_err());
    }

    #[test]
    fn cose_signature_tamper_rejected() {
        let ca = SyntheticNitroCa::generate();
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let nonce = [11u8; 32];
        let tls_key = b"fake-spki-der-bytes-cose-test";
        let now = now_ms();

        let mut doc = ca.sign_document(now, &pcrs, &binding, &nonce, tls_key);
        let last_idx = doc.len() - 1;
        doc[last_idx] ^= 0x01;
        assert!(
            verify_bound_evidence(&doc, &nonce, &binding, &pcrs, tls_key, &ca.root_der, now)
                .is_err()
        );
    }

    #[test]
    fn binding_mismatch_rejected() {
        let ca = SyntheticNitroCa::generate();
        let ctx = DeploymentContext {
            network: "11111111111111111111111111111111".into(),
            program: "11111111111111111111111111111111".into(),
            provider: "11111111111111111111111111111111".into(),
            manifest_hash: "ab".repeat(32),
        };
        let binding = deployment_binding(&ctx).unwrap();
        let wrong_binding = deployment_binding(&DeploymentContext {
            manifest_hash: "cd".repeat(32),
            ..ctx
        })
        .unwrap();
        let pcrs = PcrExpectations {
            pcr0: [b'I'; 48],
            pcr3: [b'P'; 48],
        };
        let nonce = [22u8; 32];
        let tls_key = b"fake-spki-der-bytes-binding-test";
        let now = now_ms();

        let doc = ca.sign_document(now, &pcrs, &binding, &nonce, tls_key);
        assert!(verify_bound_evidence(
            &doc,
            &nonce,
            &wrong_binding,
            &pcrs,
            tls_key,
            &ca.root_der,
            now
        )
        .is_err());
    }
}
