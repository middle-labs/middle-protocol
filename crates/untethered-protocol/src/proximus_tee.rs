use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};

use crate::manifest::{require_digest, ProtocolError, MAX_SAFE_INTEGER};

pub const PROXIMUS_TEE_VERSION_V1: &str = "proximus-tee-v1";
pub const PROXIMUS_MAX_EVIDENCE_BASE64_LEN: usize = 524_288;
const MAX_CLOCK_SKEW_MS: u64 = 5_000;
const MAX_VERDICT_LIFETIME_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProximusTeeCpu {
    #[serde(rename = "sev-snp")]
    SevSnp,
    #[serde(rename = "tdx")]
    Tdx,
}

impl ProximusTeeCpu {
    pub fn as_str(self) -> &'static str {
        match self {
            ProximusTeeCpu::SevSnp => "sev-snp",
            ProximusTeeCpu::Tdx => "tdx",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        match value {
            "sev-snp" => Ok(ProximusTeeCpu::SevSnp),
            "tdx" => Ok(ProximusTeeCpu::Tdx),
            _ => Err(ProtocolError::Invalid(
                "Unsupported Proximus TEE CPU type (expected sev-snp or tdx)".into(),
            )),
        }
    }
}

/// Pinned out-of-band trust policy for an enrolled Proximus confidential GPU assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProximusTeePolicy {
    pub workspace_id: String,
    pub assignment_id: String,
    pub hostname: String,
    pub image_digest: String,
    pub manifest_sha256: String,
    pub cpu: ProximusTeeCpu,
    pub measurement: String,
    pub tls_spki_sha256: String,
    pub verifier_ed25519: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximusTeeChallenge {
    pub version: String,
    pub workspace_id: String,
    pub assignment_id: String,
    pub nonce: String,
    pub server_nonce: String,
    pub hostname: String,
    pub tls_spki_sha256: String,
    pub image_digest: String,
    pub manifest_sha256: String,
    pub cpu: ProximusTeeCpu,
    pub measurement: String,
    pub verifier_ed25519: String,
    pub expires_at: String,
    pub report_data: String,
    pub gpu_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximusTeeEvidence {
    pub verified_at: u64,
    pub cpu_quote: String,
    pub gpu_evidence: String,
    pub gpu_cc: bool,
    pub debug: bool,
    pub tls_in_guest: bool,
    pub operator_access: bool,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximusTeeReceiptData {
    pub challenge: ProximusTeeChallenge,
    pub evidence: ProximusTeeEvidence,
    pub valid_until: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximusTeeEnvelope {
    pub ok: bool,
    pub data: ProximusTeeReceiptData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProximusTeeAttestationResponse {
    Envelope(ProximusTeeEnvelope),
    Direct(ProximusTeeReceiptData),
}

impl ProximusTeeAttestationResponse {
    pub fn into_data(self) -> Result<ProximusTeeReceiptData, ProtocolError> {
        match self {
            ProximusTeeAttestationResponse::Envelope(ProximusTeeEnvelope { ok: true, data }) => {
                Ok(data)
            }
            ProximusTeeAttestationResponse::Envelope(ProximusTeeEnvelope { ok: false, .. }) => Err(
                ProtocolError::Invalid("Proximus attestation response has ok=false".into()),
            ),
            ProximusTeeAttestationResponse::Direct(data) => Ok(data),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProximusTeeReceipt {
    pub cpu: ProximusTeeCpu,
    pub measurement: String,
    pub image_digest: String,
    pub manifest_sha256: String,
    pub tls_spki_sha256: String,
    pub verifier_ed25519: String,
    pub report_data: String,
    pub gpu_nonce: String,
    pub cpu_quote_sha256: String,
    pub gpu_evidence_sha256: String,
    pub verified_at_ms: u64,
    pub valid_until_ms: u64,
    pub cpu_quote_base64: String,
    pub gpu_evidence_base64: String,
}

pub fn is_valid_uuid(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn is_valid_proximus_hostname(hostname: &str) -> bool {
    let Some(label) = hostname.strip_suffix(".proximus.sh") else {
        return false;
    };
    let b = label.as_bytes();
    if b.len() < 2 || b.len() > 63 {
        return false;
    }
    let valid_edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !valid_edge(b[0]) || !valid_edge(b[b.len() - 1]) {
        return false;
    }
    b.iter().all(|&c| valid_edge(c) || c == b'-')
}

pub fn require_prefixed_sha256(value: &str) -> Result<(), ProtocolError> {
    let Some(hex_part) = value.strip_prefix("sha256:") else {
        return Err(ProtocolError::Invalid(
            "Expected sha256:<64-hex> image digest".into(),
        ));
    };
    require_digest(hex_part, 64)
}

fn require_lower_hex(value: &str, len: usize, label: &str) -> Result<(), ProtocolError> {
    if value.len() != len
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProtocolError::Invalid(format!(
            "Invalid {label}: expected {len} lowercase hex characters"
        )));
    }
    Ok(())
}

fn decode_canonical_base64(
    text: &str,
    max_len: usize,
    label: &str,
) -> Result<Vec<u8>, ProtocolError> {
    if text.is_empty() || text.len() > max_len {
        return Err(ProtocolError::Invalid(format!(
            "Invalid {label} base64 length"
        )));
    }
    let decoded = BASE64_STANDARD
        .decode(text.as_bytes())
        .map_err(|_| ProtocolError::Invalid(format!("Invalid {label} base64 encoding")))?;
    if BASE64_STANDARD.encode(&decoded) != text {
        return Err(ProtocolError::Invalid(format!(
            "Non-canonical {label} base64 encoding"
        )));
    }
    Ok(decoded)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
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

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Strictly parses an RFC 3339 timestamp (with `Z` or `±HH:MM` offset and optional fractional seconds)
/// into Unix epoch milliseconds.
pub fn parse_rfc3339_ms(input: &str, require_utc_z: bool) -> Result<u64, ProtocolError> {
    let err = || ProtocolError::Invalid("Invalid RFC 3339 timestamp".into());
    if !input.is_ascii() {
        return Err(err());
    }
    let b = input.as_bytes();
    if b.len() < 20 {
        return Err(err());
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(err());
    }
    let parse_digits = |slice: &str| -> Result<u32, ProtocolError> {
        if !slice.bytes().all(|c| c.is_ascii_digit()) {
            return Err(err());
        }
        slice.parse::<u32>().map_err(|_| err())
    };
    let year = i64::from(parse_digits(&input[0..4])?);
    let month = parse_digits(&input[5..7])?;
    let day = parse_digits(&input[8..10])?;
    let hour = parse_digits(&input[11..13])?;
    let minute = parse_digits(&input[14..16])?;
    let second = parse_digits(&input[17..19])?;

    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(err());
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }

    let mut pos = 19usize;
    let mut millis: u64 = 0;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac = &input[frac_start..pos];
        if frac.is_empty() || frac.len() > 9 {
            return Err(err());
        }
        // Match JS Date.parse millisecond truncation of fractional seconds.
        let mut padded = [b'0'; 3];
        for (i, ch) in frac.bytes().take(3).enumerate() {
            padded[i] = ch;
        }
        let ms_str = std::str::from_utf8(&padded).map_err(|_| err())?;
        millis = ms_str.parse::<u64>().map_err(|_| err())?;
    }

    let tz = &input[pos..];
    let offset_secs: i64 = if tz == "Z" {
        0
    } else if !require_utc_z && tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign = if tz.starts_with('+') { 1i64 } else { -1i64 };
        if tz.as_bytes()[3] != b':' {
            return Err(err());
        }
        let tz_h = parse_digits(&tz[1..3])?;
        let tz_m = parse_digits(&tz[4..6])?;
        if tz_h > 23 || tz_m > 59 {
            return Err(err());
        }
        sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60)
    } else {
        return Err(err());
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(i64::from(hour) * 3_600))
        .and_then(|v| v.checked_add(i64::from(minute) * 60))
        .and_then(|v| v.checked_add(i64::from(second)))
        .and_then(|v| v.checked_sub(offset_secs))
        .ok_or_else(err)?;
    if secs < 0 {
        return Err(err());
    }
    (secs as u64)
        .checked_mul(1_000)
        .and_then(|v| v.checked_add(millis))
        .ok_or_else(err)
}

pub fn validate_proximus_tee_policy(policy: &ProximusTeePolicy) -> Result<(), ProtocolError> {
    if !is_valid_uuid(&policy.workspace_id) {
        return Err(ProtocolError::Invalid(
            "Invalid Proximus workspace_id".into(),
        ));
    }
    if !is_valid_uuid(&policy.assignment_id) {
        return Err(ProtocolError::Invalid(
            "Invalid Proximus assignment_id".into(),
        ));
    }
    if !is_valid_proximus_hostname(&policy.hostname) {
        return Err(ProtocolError::Invalid(
            "Invalid Proximus TEE hostname (expected <label>.proximus.sh)".into(),
        ));
    }
    require_prefixed_sha256(&policy.image_digest)?;
    require_digest(&policy.manifest_sha256, 64)?;
    require_digest(&policy.measurement, 96)?;
    require_digest(&policy.tls_spki_sha256, 64)?;
    require_digest(&policy.verifier_ed25519, 64)?;
    Ok(())
}

/// Offline verification of a `proximus-tee-v1` attestation receipt matching Proximus's
/// canonical `verify-compute-receipt.mjs` contract.
///
/// Callers must additionally pin `tls_spki_sha256` on the direct TLS connection to
/// `policy.hostname` and validate vendor CPU/GPU certificate chains before sending secrets.
pub fn verify_proximus_tee_receipt(
    receipt: &ProximusTeeReceiptData,
    policy: &ProximusTeePolicy,
    expected_nonce: &str,
    now_ms: u64,
) -> Result<VerifiedProximusTeeReceipt, ProtocolError> {
    validate_proximus_tee_policy(policy)?;
    require_lower_hex(expected_nonce, 64, "nonce")?;

    let c = &receipt.challenge;
    let e = &receipt.evidence;

    if c.version != PROXIMUS_TEE_VERSION_V1 {
        return Err(ProtocolError::Invalid(
            "Unsupported Proximus TEE receipt version".into(),
        ));
    }
    if c.workspace_id != policy.workspace_id
        || c.assignment_id != policy.assignment_id
        || c.hostname != policy.hostname
        || c.image_digest != policy.image_digest
        || c.manifest_sha256 != policy.manifest_sha256
        || c.measurement != policy.measurement
        || c.cpu != policy.cpu
        || c.tls_spki_sha256 != policy.tls_spki_sha256
        || c.verifier_ed25519 != policy.verifier_ed25519
    {
        return Err(ProtocolError::Invalid(
            "Proximus TEE receipt does not match pinned deployment policy".into(),
        ));
    }
    if c.nonce != expected_nonce {
        return Err(ProtocolError::Invalid(
            "Proximus TEE receipt nonce mismatch".into(),
        ));
    }
    require_lower_hex(&c.server_nonce, 64, "server_nonce")?;
    require_lower_hex(&c.report_data, 128, "report_data")?;
    require_lower_hex(&c.gpu_nonce, 64, "gpu_nonce")?;

    if e.verified_at == 0 || e.verified_at > MAX_SAFE_INTEGER {
        return Err(ProtocolError::Invalid(
            "Invalid verified_at timestamp".into(),
        ));
    }
    if e.verified_at > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(ProtocolError::Invalid(
            "Proximus TEE receipt verified_at is in the future".into(),
        ));
    }
    let expires_at_ms = parse_rfc3339_ms(&c.expires_at, false)?;
    let valid_until_ms = parse_rfc3339_ms(&receipt.valid_until, true)?;
    let expected_expiry = expires_at_ms.min(e.verified_at.saturating_add(MAX_VERDICT_LIFETIME_MS));
    if expected_expiry <= now_ms || valid_until_ms != expected_expiry {
        return Err(ProtocolError::Invalid(
            "Proximus TEE receipt is expired or has inconsistent valid_until".into(),
        ));
    }

    if !e.gpu_cc || e.debug || !e.tls_in_guest || e.operator_access {
        return Err(ProtocolError::Invalid(
            "Proximus TEE receipt failed hardware isolation assertions".into(),
        ));
    }

    // Recompute canonical SHA-512 report_data and SHA-256 gpu_nonce.
    let report_array = json!([
        c.version,
        c.workspace_id,
        c.assignment_id,
        expected_nonce,
        c.server_nonce,
        c.hostname,
        c.tls_spki_sha256,
        c.image_digest,
        c.manifest_sha256,
        c.cpu.as_str(),
        c.measurement,
        c.verifier_ed25519,
        c.expires_at,
    ]);
    let report_json = serde_json::to_vec(&report_array)
        .map_err(|_| ProtocolError::Invalid("Failed to serialize challenge array".into()))?;
    let report_bytes: [u8; 64] = Sha512::digest(&report_json).into();
    let report_hex = hex::encode(report_bytes);
    if c.report_data != report_hex {
        return Err(ProtocolError::Invalid(
            "Proximus TEE report_data digest mismatch".into(),
        ));
    }
    let gpu_nonce_hex = hex::encode(Sha256::digest(report_bytes));
    if c.gpu_nonce != gpu_nonce_hex {
        return Err(ProtocolError::Invalid(
            "Proximus TEE gpu_nonce digest mismatch".into(),
        ));
    }

    // Decode raw CPU quote, GPU evidence, and Ed25519 signature strictly.
    let cpu_bytes =
        decode_canonical_base64(&e.cpu_quote, PROXIMUS_MAX_EVIDENCE_BASE64_LEN, "cpu_quote")?;
    let gpu_bytes = decode_canonical_base64(
        &e.gpu_evidence,
        PROXIMUS_MAX_EVIDENCE_BASE64_LEN,
        "gpu_evidence",
    )?;
    if e.signature.len() != 88 {
        return Err(ProtocolError::Invalid(
            "Invalid Proximus verifier signature length".into(),
        ));
    }
    let sig_bytes = decode_canonical_base64(&e.signature, 88, "signature")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProtocolError::Invalid("Invalid Ed25519 signature length".into()))?;

    let cpu_quote_sha256 = hex::encode(Sha256::digest(&cpu_bytes));
    let gpu_evidence_sha256 = hex::encode(Sha256::digest(&gpu_bytes));

    // Verify Ed25519 verifier signature over canonical verdict JSON array.
    let verdict_array = json!([
        c.version,
        report_hex,
        gpu_nonce_hex,
        e.verified_at,
        cpu_quote_sha256,
        gpu_evidence_sha256,
        true,
        false,
        true,
        false,
    ]);
    let verdict_bytes = serde_json::to_vec(&verdict_array)
        .map_err(|_| ProtocolError::Invalid("Failed to serialize verdict array".into()))?;
    let vk_bytes = hex::decode(&policy.verifier_ed25519)
        .map_err(|_| ProtocolError::Invalid("Invalid verifier_ed25519 hex".into()))?;
    let vk_arr: [u8; 32] = vk_bytes
        .try_into()
        .map_err(|_| ProtocolError::Invalid("Invalid verifier_ed25519 length".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&vk_arr)
        .map_err(|_| ProtocolError::Invalid("Invalid verifier Ed25519 public key".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(&verdict_bytes, &signature)
        .map_err(|_| ProtocolError::Invalid("Proximus TEE verifier signature invalid".into()))?;

    // Inspect raw binary CPU attestation report bytes for report_data, measurement, and debug bit.
    let measurement_bytes = hex::decode(&c.measurement)
        .map_err(|_| ProtocolError::Invalid("Invalid measurement hex".into()))?;
    match c.cpu {
        ProximusTeeCpu::SevSnp => {
            if cpu_bytes.len() < 192 {
                return Err(ProtocolError::Invalid(
                    "SEV-SNP CPU quote is truncated".into(),
                ));
            }
            if &cpu_bytes[80..144] != report_bytes.as_slice() {
                return Err(ProtocolError::Invalid(
                    "SEV-SNP quote report_data mismatch".into(),
                ));
            }
            if &cpu_bytes[144..192] != measurement_bytes.as_slice() {
                return Err(ProtocolError::Invalid(
                    "SEV-SNP quote measurement mismatch".into(),
                ));
            }
            let policy_word =
                u32::from_le_bytes([cpu_bytes[8], cpu_bytes[9], cpu_bytes[10], cpu_bytes[11]]);
            if (policy_word & (1 << 19)) != 0 {
                return Err(ProtocolError::Invalid(
                    "SEV-SNP quote has debug bit enabled".into(),
                ));
            }
        }
        ProximusTeeCpu::Tdx => {
            if cpu_bytes.len() < 2 {
                return Err(ProtocolError::Invalid("TDX CPU quote is truncated".into()));
            }
            let quote_ver = u16::from_le_bytes([cpu_bytes[0], cpu_bytes[1]]);
            if quote_ver != 4 && quote_ver != 5 {
                return Err(ProtocolError::Invalid(
                    "Unsupported Intel TDX quote version (expected v4 or v5)".into(),
                ));
            }
            let body: usize = if quote_ver == 5 { 54 } else { 48 };
            if cpu_bytes.len() < body + 584 {
                return Err(ProtocolError::Invalid("TDX CPU quote is truncated".into()));
            }
            if &cpu_bytes[body + 520..body + 584] != report_bytes.as_slice() {
                return Err(ProtocolError::Invalid(
                    "TDX quote report_data mismatch".into(),
                ));
            }
            if &cpu_bytes[body + 136..body + 184] != measurement_bytes.as_slice() {
                return Err(ProtocolError::Invalid(
                    "TDX quote measurement mismatch".into(),
                ));
            }
            if (cpu_bytes[body + 120] & 1) != 0 {
                return Err(ProtocolError::Invalid(
                    "TDX quote has debug attribute enabled".into(),
                ));
            }
        }
    }

    Ok(VerifiedProximusTeeReceipt {
        cpu: c.cpu,
        measurement: c.measurement.clone(),
        image_digest: c.image_digest.clone(),
        manifest_sha256: c.manifest_sha256.clone(),
        tls_spki_sha256: c.tls_spki_sha256.clone(),
        verifier_ed25519: c.verifier_ed25519.clone(),
        report_data: report_hex,
        gpu_nonce: gpu_nonce_hex,
        cpu_quote_sha256,
        gpu_evidence_sha256,
        verified_at_ms: e.verified_at,
        valid_until_ms,
        cpu_quote_base64: e.cpu_quote.clone(),
        gpu_evidence_base64: e.gpu_evidence.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_signed_fixture(
        cpu: ProximusTeeCpu,
        tdx_version: u16,
    ) -> (ProximusTeeReceiptData, ProximusTeePolicy, String, u64) {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifier_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let nonce = "11".repeat(32);
        let server_nonce = "22".repeat(32);
        let measurement = "ab".repeat(48);
        let policy = ProximusTeePolicy {
            workspace_id: "25ef0ec9-2d85-483d-8a07-76a8e0fdff6c".into(),
            assignment_id: "23ec13d9-5bd2-4bba-a359-a45178cccbf9".into(),
            hostname: "gpu-01.proximus.sh".into(),
            image_digest: format!("sha256:{}", "33".repeat(32)),
            manifest_sha256: "44".repeat(32),
            cpu,
            measurement: measurement.clone(),
            tls_spki_sha256: "55".repeat(32),
            verifier_ed25519: verifier_hex.clone(),
        };

        // 2026-12-18T00:00:00.000Z in ms
        let now_ms = parse_rfc3339_ms("2026-12-18T00:00:00.000Z", true).unwrap();
        let verified_at = now_ms - 1_000;
        let expires_at = "2026-12-18T00:05:00.000Z".to_string();
        let valid_until = "2026-12-18T00:00:59.000Z".to_string(); // min(expires_at, verified_at + 60_000)

        let report_json = serde_json::to_vec(&json!([
            PROXIMUS_TEE_VERSION_V1,
            policy.workspace_id,
            policy.assignment_id,
            nonce,
            server_nonce,
            policy.hostname,
            policy.tls_spki_sha256,
            policy.image_digest,
            policy.manifest_sha256,
            policy.cpu.as_str(),
            policy.measurement,
            policy.verifier_ed25519,
            expires_at,
        ]))
        .unwrap();
        let report_bytes: [u8; 64] = Sha512::digest(&report_json).into();
        let report_hex = hex::encode(report_bytes);
        let gpu_nonce_hex = hex::encode(Sha256::digest(report_bytes));
        let meas_bytes = hex::decode(&measurement).unwrap();

        let mut cpu_raw = match cpu {
            ProximusTeeCpu::SevSnp => {
                let mut buf = vec![0u8; 256];
                buf[80..144].copy_from_slice(&report_bytes);
                buf[144..192].copy_from_slice(&meas_bytes);
                buf
            }
            ProximusTeeCpu::Tdx => {
                let body = if tdx_version == 5 { 54 } else { 48 };
                let mut buf = vec![0u8; body + 600];
                buf[0..2].copy_from_slice(&tdx_version.to_le_bytes());
                buf[body + 136..body + 184].copy_from_slice(&meas_bytes);
                buf[body + 520..body + 584].copy_from_slice(&report_bytes);
                buf
            }
        };
        // Ensure zero-debug bytes
        if matches!(cpu, ProximusTeeCpu::SevSnp) {
            cpu_raw[8..12].copy_from_slice(&0u32.to_le_bytes());
        }
        let gpu_raw = b"synthetic-nvidia-cc-evidence".to_vec();
        let cpu_b64 = BASE64_STANDARD.encode(&cpu_raw);
        let gpu_b64 = BASE64_STANDARD.encode(&gpu_raw);
        let cpu_sha = hex::encode(Sha256::digest(&cpu_raw));
        let gpu_sha = hex::encode(Sha256::digest(&gpu_raw));

        let verdict_msg = serde_json::to_vec(&json!([
            PROXIMUS_TEE_VERSION_V1,
            report_hex,
            gpu_nonce_hex,
            verified_at,
            cpu_sha,
            gpu_sha,
            true,
            false,
            true,
            false,
        ]))
        .unwrap();
        let sig = signing_key.sign(&verdict_msg);
        let sig_b64 = BASE64_STANDARD.encode(sig.to_bytes());

        let receipt = ProximusTeeReceiptData {
            challenge: ProximusTeeChallenge {
                version: PROXIMUS_TEE_VERSION_V1.into(),
                workspace_id: policy.workspace_id.clone(),
                assignment_id: policy.assignment_id.clone(),
                nonce: nonce.clone(),
                server_nonce,
                hostname: policy.hostname.clone(),
                tls_spki_sha256: policy.tls_spki_sha256.clone(),
                image_digest: policy.image_digest.clone(),
                manifest_sha256: policy.manifest_sha256.clone(),
                cpu,
                measurement,
                verifier_ed25519: verifier_hex,
                expires_at,
                report_data: report_hex,
                gpu_nonce: gpu_nonce_hex,
            },
            evidence: ProximusTeeEvidence {
                verified_at,
                cpu_quote: cpu_b64,
                gpu_evidence: gpu_b64,
                gpu_cc: true,
                debug: false,
                tls_in_guest: true,
                operator_access: false,
                signature: sig_b64,
            },
            valid_until,
        };
        (receipt, policy, nonce, now_ms)
    }

    #[test]
    fn verifies_valid_sev_snp_and_tdx_v4_v5_receipts() {
        for (cpu, ver) in [
            (ProximusTeeCpu::SevSnp, 0),
            (ProximusTeeCpu::Tdx, 4),
            (ProximusTeeCpu::Tdx, 5),
        ] {
            let (receipt, policy, nonce, now_ms) = build_signed_fixture(cpu, ver);
            let verified = verify_proximus_tee_receipt(&receipt, &policy, &nonce, now_ms).unwrap();
            assert_eq!(verified.cpu, cpu);
            assert_eq!(verified.measurement, policy.measurement);
            assert_eq!(verified.tls_spki_sha256, policy.tls_spki_sha256);
        }
    }

    #[test]
    fn rejects_tampered_nonce_debug_bit_booleans_expiry_and_pins() {
        let (receipt, policy, nonce, now_ms) = build_signed_fixture(ProximusTeeCpu::SevSnp, 0);

        // Wrong buyer nonce
        assert!(verify_proximus_tee_receipt(&receipt, &policy, &"99".repeat(32), now_ms).is_err());

        // Expired valid_until
        assert!(verify_proximus_tee_receipt(&receipt, &policy, &nonce, now_ms + 65_000).is_err());

        // Future verified_at beyond 5s skew
        assert!(verify_proximus_tee_receipt(&receipt, &policy, &nonce, now_ms - 10_000).is_err());

        // Flipped isolation booleans
        for mutate in [
            |e: &mut ProximusTeeEvidence| e.gpu_cc = false,
            |e: &mut ProximusTeeEvidence| e.debug = true,
            |e: &mut ProximusTeeEvidence| e.tls_in_guest = false,
            |e: &mut ProximusTeeEvidence| e.operator_access = true,
        ] {
            let mut bad = receipt.clone();
            mutate(&mut bad.evidence);
            assert!(verify_proximus_tee_receipt(&bad, &policy, &nonce, now_ms).is_err());
        }

        // Mismatched SPKI pin
        let mut bad_policy = policy.clone();
        bad_policy.tls_spki_sha256 = "66".repeat(32);
        assert!(verify_proximus_tee_receipt(&receipt, &bad_policy, &nonce, now_ms).is_err());

        // SEV-SNP debug bit enabled in raw quote (even if re-signed by verifier!)
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let mut bad_debug = receipt.clone();
        let mut raw = BASE64_STANDARD
            .decode(&bad_debug.evidence.cpu_quote)
            .unwrap();
        let debug_policy: u32 = 1 << 19;
        raw[8..12].copy_from_slice(&debug_policy.to_le_bytes());
        bad_debug.evidence.cpu_quote = BASE64_STANDARD.encode(&raw);
        let verdict = serde_json::to_vec(&json!([
            PROXIMUS_TEE_VERSION_V1,
            bad_debug.challenge.report_data,
            bad_debug.challenge.gpu_nonce,
            bad_debug.evidence.verified_at,
            hex::encode(Sha256::digest(&raw)),
            hex::encode(Sha256::digest(
                BASE64_STANDARD
                    .decode(&bad_debug.evidence.gpu_evidence)
                    .unwrap()
            )),
            true,
            false,
            true,
            false,
        ]))
        .unwrap();
        bad_debug.evidence.signature =
            BASE64_STANDARD.encode(signing_key.sign(&verdict).to_bytes());
        assert!(verify_proximus_tee_receipt(&bad_debug, &policy, &nonce, now_ms).is_err());

        // TDX debug bit enabled in raw quote (even if re-signed!)
        let (tdx_receipt, tdx_policy, tdx_nonce, tdx_now) =
            build_signed_fixture(ProximusTeeCpu::Tdx, 5);
        let mut bad_tdx = tdx_receipt.clone();
        let mut tdx_raw = BASE64_STANDARD.decode(&bad_tdx.evidence.cpu_quote).unwrap();
        tdx_raw[54 + 120] |= 1;
        bad_tdx.evidence.cpu_quote = BASE64_STANDARD.encode(&tdx_raw);
        let tdx_verdict = serde_json::to_vec(&json!([
            PROXIMUS_TEE_VERSION_V1,
            bad_tdx.challenge.report_data,
            bad_tdx.challenge.gpu_nonce,
            bad_tdx.evidence.verified_at,
            hex::encode(Sha256::digest(&tdx_raw)),
            hex::encode(Sha256::digest(
                BASE64_STANDARD
                    .decode(&bad_tdx.evidence.gpu_evidence)
                    .unwrap()
            )),
            true,
            false,
            true,
            false,
        ]))
        .unwrap();
        bad_tdx.evidence.signature =
            BASE64_STANDARD.encode(signing_key.sign(&tdx_verdict).to_bytes());
        assert!(verify_proximus_tee_receipt(&bad_tdx, &tdx_policy, &tdx_nonce, tdx_now).is_err());
    }

    #[test]
    fn parses_rfc3339_with_offsets_and_fractional_ms() {
        let utc = parse_rfc3339_ms("2026-12-18T00:00:00.123Z", true).unwrap();
        let plus7 = parse_rfc3339_ms("2026-12-18T07:00:00.123+07:00", false).unwrap();
        assert_eq!(utc, plus7);
        assert!(parse_rfc3339_ms("2026-12-18T07:00:00.123+07:00", true).is_err());
        assert!(parse_rfc3339_ms("2026-02-29T00:00:00Z", true).is_err());
        assert!(parse_rfc3339_ms("2028-02-29T00:00:00Z", true).is_ok());
        // Non-ASCII UTF-8 bytes at slice offsets must return Err without panicking.
        assert!(parse_rfc3339_ms("2026-12-18T00:00:0\u{00e9}", false).is_err());
        assert!(parse_rfc3339_ms("2026-12-18T00:00:\u{2000}", false).is_err());
    }
}
