use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::{
    is_valid_tinfoil_repo, parse_solana_address, parse_u64_decimal, require_digest, ProtocolError,
    MAX_SAFE_INTEGER,
};
use crate::proximus_tee::{require_prefixed_sha256, ProximusTeeCpu};

pub const TRUST_RECEIPT_SCHEMA_V1: &str = "untethered.trust-receipt.v1";
pub const TRUST_RECEIPT_HEADER: &str = "x-untethered-trust-receipt";
pub const TRUST_RECEIPT_TEE_QUOTE_HEADER: &str = "x-untethered-tee-quote";

pub const R1_FORBIDDEN_KEYS: &[&str] = &[
    "prompt",
    "promptText",
    "promptHash",
    "response",
    "responseText",
    "responseHash",
    "email",
    "userId",
    "apiKeyId",
    "ip",
    "ipAddress",
    "mainWallet",
    "ringWallet",
    "channel",
    "channelAddress",
    "nonce",
    "signature",
    "cookie",
    "token",
];

pub const R2_FORBIDDEN_TERMS: &[&str] = &["solana", "on-chain", "on chain"];

const MAX_CERTIFICATIONS: usize = 64;

fn deserialize_present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum TrustPrivacy {
    #[serde(rename = "attested-e2ee:nitro")]
    AttestedNitro {
        pcr0: String,
        pcr3: String,
        quote_sha256: String,
        tls_peer_key_sha256: String,
    },
    #[serde(rename = "attested-e2ee:tinfoil")]
    AttestedTinfoil {
        config_repo: String,
        release_digest: String,
        quote_sha256: String,
        tls_peer_key_sha256: String,
    },
    #[serde(rename = "attested-e2ee:proximus")]
    AttestedProximus {
        cpu: String,
        measurement: String,
        image_digest: String,
        manifest_sha256: String,
        verifier_ed25519: String,
        quote_sha256: String,
        gpu_evidence_sha256: String,
        tls_peer_key_sha256: String,
    },
    #[serde(rename = "zde")]
    Zde {
        policy_hash: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_present_string"
        )]
        tls_peer_key_sha256: Option<String>,
    },
}

impl TrustPrivacy {
    pub fn tier(&self) -> &'static str {
        match self {
            TrustPrivacy::AttestedNitro { .. } => "attested-e2ee:nitro",
            TrustPrivacy::AttestedTinfoil { .. } => "attested-e2ee:tinfoil",
            TrustPrivacy::AttestedProximus { .. } => "attested-e2ee:proximus",
            TrustPrivacy::Zde { .. } => "zde",
        }
    }

    pub fn is_hardware_attested(&self) -> bool {
        matches!(
            self,
            TrustPrivacy::AttestedNitro { .. }
                | TrustPrivacy::AttestedTinfoil { .. }
                | TrustPrivacy::AttestedProximus { .. }
        )
    }

    pub fn attestation_kind(&self) -> TrustAttestationKind {
        if self.is_hardware_attested() {
            TrustAttestationKind::HardwareAttestedTee
        } else {
            TrustAttestationKind::PolicyClaim
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustCertification {
    pub label: String,
    pub expires_at: u64,
    pub evidence_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustRegistry {
    pub network: String,
    pub program: String,
    pub provider: String,
    pub manifest_hash: String,
    pub evidence_hash: String,
    pub certifications: Vec<TrustCertification>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustRetention {
    pub prompt_stored: bool,
    pub response_stored: bool,
    pub cache_retained_tokens: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_string"
    )]
    pub zdr_canary_image_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustPaymentMode {
    #[serde(rename = "ephemeral-rings-channel")]
    EphemeralRingsChannel,
    #[serde(rename = "direct-channel")]
    DirectChannel,
    #[serde(rename = "hosted-credit")]
    HostedCredit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustPayment {
    pub mode: TrustPaymentMode,
    pub cost_units: String,
    pub content_sent_to_billing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustReceiptV1 {
    pub schema: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_string"
    )]
    pub timestamp_bucket: Option<String>,
    pub privacy: TrustPrivacy,
    pub registry: TrustRegistry,
    pub retention: TrustRetention,
    pub payment: TrustPayment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustAttestationKind {
    HardwareAttestedTee,
    PolicyClaim,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustVerificationCheck {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustVerificationResult {
    pub receipt: TrustReceiptV1,
    pub tier: &'static str,
    pub attestation_kind: TrustAttestationKind,
    pub hardware_attested: bool,
    pub cost_units: u64,
    pub certification_count: usize,
    pub checks: Vec<TrustVerificationCheck>,
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Floors Unix epoch seconds down to a 5-minute UTC window (`YYYY-MM-DDTHH:MM:00Z`).
pub fn bucket_timestamp_5m(unix_secs: u64) -> Result<String, ProtocolError> {
    let floored = unix_secs - (unix_secs % 300);
    let days = (floored / 86_400) as i64;
    let secs_of_day = floored % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return Err(ProtocolError::Range(
            "Timestamp year out of supported ISO-8601 range".into(),
        ));
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:00Z"
    ))
}

pub fn is_valid_timestamp_bucket_5m(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 20 {
        return false;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || &b[17..20] != b"00Z"
    {
        return false;
    }
    let Ok(year) = value[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u32>() else {
        return false;
    };
    let Ok(hour) = value[11..13].parse::<u32>() else {
        return false;
    };
    let Ok(minute) = value[14..16].parse::<u32>() else {
        return false;
    };
    if !value[0..4].bytes().all(|c| c.is_ascii_digit())
        || !value[5..7].bytes().all(|c| c.is_ascii_digit())
        || !value[8..10].bytes().all(|c| c.is_ascii_digit())
        || !value[11..13].bytes().all(|c| c.is_ascii_digit())
        || !value[14..16].bytes().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return false;
    }
    hour <= 23 && minute <= 59 && minute.is_multiple_of(5)
}

fn normalize_key(key: &str) -> String {
    key.bytes()
        .filter(|b| !matches!(b, b'_' | b'-'))
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

fn is_forbidden_r1_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    R1_FORBIDDEN_KEYS
        .iter()
        .any(|forbidden| normalize_key(forbidden) == normalized)
}

fn contains_r2_term(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    R2_FORBIDDEN_TERMS.iter().any(|term| lower.contains(term))
}

/// Recursively verifies no R1 privacy-sensitive or linkable keys appear anywhere in a JSON value.
pub fn check_receipt_no_forbidden_keys(value: &Value) -> Result<(), ProtocolError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if is_forbidden_r1_key(key) {
                    return Err(ProtocolError::Invalid(format!(
                        "Trust receipt contains disallowed privacy-sensitive key: {key}"
                    )));
                }
                check_receipt_no_forbidden_keys(child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_receipt_no_forbidden_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Recursively verifies no R2 non-neutral terms appear in any JSON object key or string value.
pub fn check_receipt_neutrality(value: &Value) -> Result<(), ProtocolError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if contains_r2_term(key) {
                    return Err(ProtocolError::Invalid(
                        "Trust receipt contains a disallowed non-neutral term in a field name"
                            .into(),
                    ));
                }
                check_receipt_neutrality(child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_receipt_neutrality(item)?;
            }
            Ok(())
        }
        Value::String(text) => {
            if contains_r2_term(text) {
                return Err(ProtocolError::Invalid(
                    "Trust receipt contains a disallowed non-neutral term".into(),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_valid_network(network: &str) -> bool {
    let bytes = network.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_receipt_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if !(2..=32).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

fn require_canary_image_digest(value: &str) -> Result<(), ProtocolError> {
    let hex_part = value.strip_prefix("sha256:").unwrap_or(value);
    require_digest(hex_part, 64)
}

pub fn validate_trust_receipt_v1(receipt: &TrustReceiptV1) -> Result<(), ProtocolError> {
    if receipt.schema != TRUST_RECEIPT_SCHEMA_V1 {
        return Err(ProtocolError::Invalid(
            "Invalid trust receipt schema version".into(),
        ));
    }

    if let Some(bucket) = &receipt.timestamp_bucket {
        if !is_valid_timestamp_bucket_5m(bucket) {
            return Err(ProtocolError::Invalid(
                "Invalid 5-minute UTC timestamp bucket".into(),
            ));
        }
    }

    match &receipt.privacy {
        TrustPrivacy::AttestedNitro {
            pcr0,
            pcr3,
            quote_sha256,
            tls_peer_key_sha256,
        } => {
            require_digest(pcr0, 96)?;
            require_digest(pcr3, 96)?;
            require_digest(quote_sha256, 64)?;
            require_digest(tls_peer_key_sha256, 64)?;
        }
        TrustPrivacy::AttestedTinfoil {
            config_repo,
            release_digest,
            quote_sha256,
            tls_peer_key_sha256,
        } => {
            if !is_valid_tinfoil_repo(config_repo) {
                return Err(ProtocolError::Invalid(
                    "Invalid Tinfoil configuration repository".into(),
                ));
            }
            require_digest(release_digest, 64)?;
            require_digest(quote_sha256, 64)?;
            require_digest(tls_peer_key_sha256, 64)?;
        }
        TrustPrivacy::AttestedProximus {
            cpu,
            measurement,
            image_digest,
            manifest_sha256,
            verifier_ed25519,
            quote_sha256,
            gpu_evidence_sha256,
            tls_peer_key_sha256,
        } => {
            ProximusTeeCpu::parse(cpu)?;
            require_digest(measurement, 96)?;
            require_prefixed_sha256(image_digest)?;
            require_digest(manifest_sha256, 64)?;
            require_digest(verifier_ed25519, 64)?;
            require_digest(quote_sha256, 64)?;
            require_digest(gpu_evidence_sha256, 64)?;
            require_digest(tls_peer_key_sha256, 64)?;
        }
        TrustPrivacy::Zde {
            policy_hash,
            tls_peer_key_sha256,
        } => {
            require_digest(policy_hash, 64)?;
            if let Some(key) = tls_peer_key_sha256 {
                require_digest(key, 64)?;
            }
        }
    }

    if !is_valid_network(&receipt.registry.network) {
        return Err(ProtocolError::Invalid(
            "Invalid registry network identifier".into(),
        ));
    }
    parse_solana_address(&receipt.registry.program)
        .map_err(|_| ProtocolError::Invalid("Invalid registry program identifier".into()))?;
    parse_solana_address(&receipt.registry.provider)
        .map_err(|_| ProtocolError::Invalid("Invalid provider identifier".into()))?;
    require_digest(&receipt.registry.manifest_hash, 64)?;
    require_digest(&receipt.registry.evidence_hash, 64)?;

    if receipt.registry.certifications.len() > MAX_CERTIFICATIONS {
        return Err(ProtocolError::Invalid(
            "Too many registry certifications".into(),
        ));
    }
    for cert in &receipt.registry.certifications {
        if !is_valid_receipt_label(&cert.label) {
            return Err(ProtocolError::Invalid(
                "Invalid certification label identifier".into(),
            ));
        }
        if cert.expires_at == 0 || cert.expires_at > MAX_SAFE_INTEGER {
            return Err(ProtocolError::Invalid(
                "Invalid certification expiration timestamp".into(),
            ));
        }
        require_digest(&cert.evidence_hash, 64)?;
    }

    if receipt.retention.prompt_stored
        || receipt.retention.response_stored
        || receipt.retention.cache_retained_tokens != 0
    {
        return Err(ProtocolError::Invalid(
            "Trust receipt retention invariants require zero stored content or cache".into(),
        ));
    }
    if let Some(digest) = &receipt.retention.zdr_canary_image_digest {
        require_canary_image_digest(digest)?;
    }

    parse_u64_decimal(&receipt.payment.cost_units)
        .map_err(|_| ProtocolError::Invalid("Invalid payment costUnits decimal u64".into()))?;
    if receipt.payment.content_sent_to_billing {
        return Err(ProtocolError::Invalid(
            "Trust receipt payment invariant requires contentSentToBilling to be false".into(),
        ));
    }

    let serialized_value = serde_json::to_value(receipt)
        .map_err(|_| ProtocolError::Invalid("Failed to serialize trust receipt".into()))?;
    check_receipt_neutrality(&serialized_value)?;
    check_receipt_no_forbidden_keys(&serialized_value)?;
    let serialized_json = serde_json::to_string(receipt)
        .map_err(|_| ProtocolError::Invalid("Failed to serialize trust receipt".into()))?;
    if contains_r2_term(&serialized_json) {
        return Err(ProtocolError::Invalid(
            "Serialized trust receipt contains a disallowed non-neutral term".into(),
        ));
    }

    Ok(())
}

pub fn decode_trust_receipt_v1(value: &Value) -> Result<TrustReceiptV1, ProtocolError> {
    check_receipt_neutrality(value)?;
    check_receipt_no_forbidden_keys(value)?;
    let receipt: TrustReceiptV1 = serde_json::from_value(value.clone())
        .map_err(|_| ProtocolError::Invalid("Invalid trust receipt schema".into()))?;
    validate_trust_receipt_v1(&receipt)?;
    Ok(receipt)
}

pub fn parse_trust_receipt_v1(raw: &str) -> Result<TrustReceiptV1, ProtocolError> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|_| ProtocolError::Invalid("Invalid trust receipt JSON".into()))?;
    check_receipt_neutrality(&value)?;
    check_receipt_no_forbidden_keys(&value)?;
    let receipt: TrustReceiptV1 = serde_json::from_str(raw)
        .map_err(|_| ProtocolError::Invalid("Invalid trust receipt schema".into()))?;
    validate_trust_receipt_v1(&receipt)?;
    Ok(receipt)
}

pub fn verify_trust_receipt_v1(
    receipt: &TrustReceiptV1,
) -> Result<TrustVerificationResult, ProtocolError> {
    validate_trust_receipt_v1(receipt)?;
    let cost_units = parse_u64_decimal(&receipt.payment.cost_units)
        .map_err(|_| ProtocolError::Invalid("Invalid payment costUnits decimal u64".into()))?;
    let attestation_kind = receipt.privacy.attestation_kind();
    let hardware_attested = receipt.privacy.is_hardware_attested();
    let tier = receipt.privacy.tier();
    let certification_count = receipt.registry.certifications.len();
    let checks = vec![
        TrustVerificationCheck {
            id: "schema-v1".into(),
            passed: true,
            detail: "Matches untethered.trust-receipt.v1 schema with zero unknown fields.".into(),
        },
        TrustVerificationCheck {
            id: "r1-anonymity".into(),
            passed: true,
            detail: "Contains zero prompt, response, or user-identifying fields.".into(),
        },
        TrustVerificationCheck {
            id: "r2-neutral-packaging".into(),
            passed: true,
            detail: "Contains zero non-neutral ledger terminology.".into(),
        },
        TrustVerificationCheck {
            id: "retention-invariants".into(),
            passed: true,
            detail: "Declares promptStored=false, responseStored=false, cacheRetainedTokens=0."
                .into(),
        },
        TrustVerificationCheck {
            id: "payment-invariants".into(),
            passed: true,
            detail: "Declares contentSentToBilling=false and valid u64 costUnits.".into(),
        },
        TrustVerificationCheck {
            id: "privacy-tier".into(),
            passed: true,
            detail: if hardware_attested {
                format!("Hardware-attested TEE execution claim ({tier}).")
            } else {
                "Policy-claim-only ZDE execution declaration (zde).".into()
            },
        },
    ];

    Ok(TrustVerificationResult {
        receipt: receipt.clone(),
        tier,
        attestation_kind,
        hardware_attested,
        cost_units,
        certification_count,
        checks,
    })
}

pub fn verify_trust_receipt_v1_str(raw: &str) -> Result<TrustVerificationResult, ProtocolError> {
    let receipt = parse_trust_receipt_v1(raw)?;
    verify_trust_receipt_v1(&receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_zde_value() -> Value {
        json!({
            "schema": "untethered.trust-receipt.v1",
            "timestampBucket": "2026-11-30T17:45:00Z",
            "privacy": {
                "tier": "zde",
                "policyHash": "212e0e5fedc888ed7d18144aeb1af6ea7fe74ac6d36475515c2403a126f09727",
                "tlsPeerKeySha256": "aa".repeat(32)
            },
            "registry": {
                "network": "devnet",
                "program": "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP",
                "provider": "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM",
                "manifestHash": "3173121d5d5fe351a750718f31874b57c3e11289abd41fc0eea8bf201204b7a8",
                "evidenceHash": "bb".repeat(32),
                "certifications": [
                    {
                        "label": "zdrcanary",
                        "expiresAt": 1796000000u64,
                        "evidenceHash": "cc".repeat(32)
                    }
                ]
            },
            "retention": {
                "promptStored": false,
                "responseStored": false,
                "cacheRetainedTokens": 0,
                "zdrCanaryImageDigest": format!("sha256:{}", "dd".repeat(32))
            },
            "payment": {
                "mode": "hosted-credit",
                "costUnits": "200",
                "contentSentToBilling": false
            }
        })
    }

    #[test]
    fn timestamp_bucketing_handles_leap_years_and_boundaries() {
        assert_eq!(bucket_timestamp_5m(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(
            bucket_timestamp_5m(1_709_251_199).unwrap(),
            "2024-02-29T23:55:00Z"
        );
        assert_eq!(
            bucket_timestamp_5m(1_796_060_999).unwrap(),
            "2026-11-30T17:45:00Z"
        );
        assert_eq!(
            bucket_timestamp_5m(1_796_061_000).unwrap(),
            "2026-11-30T17:50:00Z"
        );
        assert!(is_valid_timestamp_bucket_5m("2024-02-29T23:55:00Z"));
        assert!(!is_valid_timestamp_bucket_5m("2025-02-29T23:55:00Z"));
        assert!(!is_valid_timestamp_bucket_5m("2026-02-31T12:00:00Z"));
        assert!(!is_valid_timestamp_bucket_5m("2026-11-30T17:47:00Z"));
        assert!(!is_valid_timestamp_bucket_5m("2026-11-30T17:45:01Z"));
        assert!(!is_valid_timestamp_bucket_5m("2026-11-30T24:00:00Z"));
    }

    #[test]
    fn r1_rejects_every_forbidden_key_but_allows_cache_retained_tokens() {
        let valid = decode_trust_receipt_v1(&sample_zde_value()).unwrap();
        let verified = verify_trust_receipt_v1(&valid).unwrap();
        assert_eq!(verified.tier, "zde");
        assert!(!verified.hardware_attested);
        assert_eq!(verified.attestation_kind, TrustAttestationKind::PolicyClaim);
        assert_eq!(verified.cost_units, 200);
        assert_eq!(verified.certification_count, 1);

        let all_forbidden = [
            "prompt",
            "promptText",
            "promptHash",
            "response",
            "responseText",
            "responseHash",
            "email",
            "userId",
            "user_id",
            "apiKeyId",
            "ip",
            "ipAddress",
            "mainWallet",
            "ringWallet",
            "channel",
            "channelAddress",
            "nonce",
            "signature",
            "cookie",
            "token",
        ];
        for key in all_forbidden {
            let mut bad = sample_zde_value();
            bad["registry"]
                .as_object_mut()
                .unwrap()
                .insert(key.to_string(), json!("redacted"));
            let err = decode_trust_receipt_v1(&bad).unwrap_err();
            assert!(
                err.to_string().contains("privacy-sensitive"),
                "key {key} error: {err}"
            );
        }
    }

    #[test]
    fn r2_errors_never_contain_forbidden_terms() {
        let mut bad_net = sample_zde_value();
        bad_net["registry"]["network"] = json!("Solana-devnet");
        let err = decode_trust_receipt_v1(&bad_net).unwrap_err().to_string();
        assert!(!contains_r2_term(&err));

        let mut bad_prog = sample_zde_value();
        bad_prog["registry"]["program"] = json!("not-base58");
        let err = decode_trust_receipt_v1(&bad_prog).unwrap_err().to_string();
        assert!(!contains_r2_term(&err));

        let mut bad_prov = sample_zde_value();
        bad_prov["registry"]["provider"] = json!("not-base58");
        let err = decode_trust_receipt_v1(&bad_prov).unwrap_err().to_string();
        assert!(!contains_r2_term(&err));
    }

    #[test]
    fn duplicate_keys_and_explicit_nulls_are_rejected() {
        let raw_dup = r#"{
            "schema": "untethered.trust-receipt.v1",
            "schema": "untethered.trust-receipt.v1",
            "privacy": { "tier": "zde", "policyHash": "212e0e5fedc888ed7d18144aeb1af6ea7fe74ac6d36475515c2403a126f09727" },
            "registry": {
                "network": "devnet",
                "program": "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP",
                "provider": "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM",
                "manifestHash": "3173121d5d5fe351a750718f31874b57c3e11289abd41fc0eea8bf201204b7a8",
                "evidenceHash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "certifications": []
            },
            "retention": { "promptStored": false, "responseStored": false, "cacheRetainedTokens": 0 },
            "payment": { "mode": "hosted-credit", "costUnits": "200", "contentSentToBilling": false }
        }"#;
        assert!(parse_trust_receipt_v1(raw_dup).is_err());

        let mut null_bucket = sample_zde_value();
        null_bucket["timestampBucket"] = Value::Null;
        assert!(decode_trust_receipt_v1(&null_bucket).is_err());
    }

    #[test]
    fn proximus_attested_receipt_validates_as_hardware_attested_and_r1_r2_clean() {
        let mut val = sample_zde_value();
        val["privacy"] = json!({
            "tier": "attested-e2ee:proximus",
            "cpu": "sev-snp",
            "measurement": "ab".repeat(48),
            "imageDigest": format!("sha256:{}", "11".repeat(32)),
            "manifestSha256": "22".repeat(32),
            "verifierEd25519": "33".repeat(32),
            "quoteSha256": "44".repeat(32),
            "gpuEvidenceSha256": "55".repeat(32),
            "tlsPeerKeySha256": "66".repeat(32)
        });
        let receipt = decode_trust_receipt_v1(&val).unwrap();
        let verified = verify_trust_receipt_v1(&receipt).unwrap();
        assert_eq!(verified.tier, "attested-e2ee:proximus");
        assert!(verified.hardware_attested);
        assert_eq!(
            verified.attestation_kind,
            TrustAttestationKind::HardwareAttestedTee
        );

        let mut bad_cpu = val.clone();
        bad_cpu["privacy"]["cpu"] = json!("sgx");
        assert!(decode_trust_receipt_v1(&bad_cpu).is_err());
    }
}
