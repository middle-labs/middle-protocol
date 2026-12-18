use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::proximus_tee::{require_prefixed_sha256, ProximusTeeCpu};

const TOKENS_PER_MILLION: u128 = 1_000_000;
pub(crate) const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Range(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenPrices {
    pub input: String,
    pub output: String,
    pub cache_read: String,
    pub cache_write: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PrivacyPolicy {
    AttestedProximus(AttestedProximusPrivacy),
    AttestedTinfoil(AttestedTinfoilPrivacy),
    AttestedNitro(AttestedNitroPrivacy),
    Zde(ZdePrivacy),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedProximusPrivacy {
    pub tier: String,
    pub backend: String,
    pub cpu: String,
    pub measurement: String,
    pub image_digest: String,
    pub manifest_sha256: String,
    pub tls_spki_sha256: String,
    pub verifier_ed25519: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedNitroPrivacy {
    pub tier: String,
    pub pcr0: String,
    pub pcr3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedTinfoilPrivacy {
    pub tier: String,
    pub backend: String,
    pub config_repo: String,
    pub release_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZdePrivacy {
    pub tier: String,
    pub policy_hash: String,
}

impl PrivacyPolicy {
    pub fn tier(&self) -> &'static str {
        match self {
            PrivacyPolicy::AttestedNitro(_)
            | PrivacyPolicy::AttestedTinfoil(_)
            | PrivacyPolicy::AttestedProximus(_) => "attested-e2ee",
            PrivacyPolicy::Zde(_) => "zde",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteManifest {
    pub version: u8,
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    pub prices: TokenPrices,
    pub minimum_charge: String,
    pub privacy: PrivacyPolicy,
}

/// The input bucket excludes cache hits and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub usage: TokenUsage,
    pub charge: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireQuote {
    pub usage: TokenUsage,
    pub charge: String,
}

pub fn parse_u64_decimal(value: &str) -> Result<u64, ProtocolError> {
    if value.is_empty() || value.len() > 20 {
        return Err(ProtocolError::Invalid(
            "Expected a decimal USDC base-unit amount".into(),
        ));
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'0' && bytes.len() > 1 {
        return Err(ProtocolError::Invalid(
            "Expected a decimal USDC base-unit amount".into(),
        ));
    }
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::Invalid(
            "Expected a decimal USDC base-unit amount".into(),
        ));
    }
    value
        .parse::<u64>()
        .map_err(|_| ProtocolError::Range("USDC amount exceeds u64".into()))
}

pub fn parse_solana_address(value: &str) -> Result<[u8; 32], ProtocolError> {
    if !(32..=44).contains(&value.len()) {
        return Err(ProtocolError::Invalid("Invalid Solana address".into()));
    }
    let decoded = bs58::decode(value)
        .into_vec()
        .map_err(|_| ProtocolError::Invalid("Invalid Solana address".into()))?;
    if decoded.len() != 32 {
        return Err(ProtocolError::Invalid("Invalid Solana address".into()));
    }
    // Enforce canonical base58 representation.
    if bs58::encode(&decoded).into_string() != value {
        return Err(ProtocolError::Invalid("Invalid Solana address".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub(crate) fn require_digest(value: &str, length: usize) -> Result<(), ProtocolError> {
    if value.len() != length
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || value.bytes().all(|b| b == b'0')
    {
        return Err(ProtocolError::Invalid(
            "Invalid deployment measurement or policy digest".into(),
        ));
    }
    Ok(())
}

fn is_valid_model_id(model: &str) -> bool {
    let bytes = model.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

pub(crate) fn is_valid_tinfoil_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/')
        || owner.is_empty()
        || owner.len() > 39
        || name.is_empty()
        || name.len() > 100
    {
        return false;
    }
    if name == "." || name == ".." {
        return false;
    }
    let owner_bytes = owner.as_bytes();
    if !owner_bytes[0].is_ascii_alphanumeric()
        || !owner_bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn normalize_https_origin(raw: &str) -> Result<String, ProtocolError> {
    if raw.contains('@') {
        return Err(ProtocolError::Invalid(
            "Expected a provider HTTPS origin".into(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|_| ProtocolError::Invalid("Expected a provider HTTPS origin".into()))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(ProtocolError::Invalid(
            "Expected a provider HTTPS origin".into(),
        ));
    }
    Ok(url.origin().ascii_serialization())
}

pub fn decode_manifest(input: &Value) -> Result<RouteManifest, ProtocolError> {
    if let Some(obj) = input.as_object() {
        if obj.get("version").and_then(Value::as_u64) == Some(2) {
            return Err(ProtocolError::Invalid(
                "Manifest version 2 is retired: add minimumCharge and set version 3".into(),
            ));
        }
    }
    let mut manifest: RouteManifest = serde_json::from_value(input.clone())
        .map_err(|_| ProtocolError::Invalid("Invalid route manifest schema".into()))?;
    if manifest.version != 3 {
        return Err(ProtocolError::Invalid(
            "Invalid route manifest schema".into(),
        ));
    }
    parse_solana_address(&manifest.provider)?;
    if !is_valid_model_id(&manifest.model) {
        return Err(ProtocolError::Invalid(
            "Invalid route model identifier".into(),
        ));
    }
    manifest.endpoint = normalize_https_origin(&manifest.endpoint)?;

    parse_u64_decimal(&manifest.prices.input)?;
    parse_u64_decimal(&manifest.prices.output)?;
    parse_u64_decimal(&manifest.prices.cache_read)?;
    parse_u64_decimal(&manifest.prices.cache_write)?;
    if parse_u64_decimal(&manifest.minimum_charge)? == 0 {
        return Err(ProtocolError::Invalid(
            "minimumCharge must be at least 1".into(),
        ));
    }

    match &manifest.privacy {
        PrivacyPolicy::AttestedProximus(proximus) => {
            if proximus.tier != "attested-e2ee" || proximus.backend != "proximus" {
                return Err(ProtocolError::Invalid(
                    "Invalid route manifest schema".into(),
                ));
            }
            ProximusTeeCpu::parse(&proximus.cpu)?;
            require_digest(&proximus.measurement, 96)?;
            require_prefixed_sha256(&proximus.image_digest)?;
            require_digest(&proximus.manifest_sha256, 64)?;
            require_digest(&proximus.tls_spki_sha256, 64)?;
            require_digest(&proximus.verifier_ed25519, 64)?;
        }
        PrivacyPolicy::AttestedNitro(nitro) => {
            if nitro.tier != "attested-e2ee" {
                return Err(ProtocolError::Invalid(
                    "Invalid route manifest schema".into(),
                ));
            }
            require_digest(&nitro.pcr0, 96)?;
            require_digest(&nitro.pcr3, 96)?;
        }
        PrivacyPolicy::AttestedTinfoil(tinfoil) => {
            if tinfoil.tier != "attested-e2ee" || tinfoil.backend != "tinfoil" {
                return Err(ProtocolError::Invalid(
                    "Invalid route manifest schema".into(),
                ));
            }
            if !is_valid_tinfoil_repo(&tinfoil.config_repo) {
                return Err(ProtocolError::Invalid(
                    "Invalid Tinfoil configuration repository".into(),
                ));
            }
            require_digest(&tinfoil.release_digest, 64)?;
        }
        PrivacyPolicy::Zde(zde) => {
            if zde.tier != "zde" {
                return Err(ProtocolError::Invalid(
                    "Invalid route manifest schema".into(),
                ));
            }
            require_digest(&zde.policy_hash, 64)?;
        }
    }

    Ok(manifest)
}

/// Computes the canonical SHA-256 manifest commitment matching `@untethered-router/protocol`.
pub fn hash_manifest(manifest: &RouteManifest) -> Result<[u8; 32], ProtocolError> {
    let normalized = decode_manifest(
        &serde_json::to_value(manifest)
            .map_err(|_| ProtocolError::Invalid("Failed to serialize manifest".into()))?,
    )?;
    let privacy_fields: Value = match &normalized.privacy {
        PrivacyPolicy::AttestedProximus(proximus) => {
            serde_json::json!([
                "attested-e2ee",
                "proximus",
                proximus.cpu,
                proximus.measurement,
                proximus.image_digest,
                proximus.manifest_sha256,
                proximus.tls_spki_sha256,
                proximus.verifier_ed25519
            ])
        }
        PrivacyPolicy::AttestedNitro(nitro) => {
            serde_json::json!(["attested-e2ee", nitro.pcr0, nitro.pcr3])
        }
        PrivacyPolicy::AttestedTinfoil(tinfoil) => {
            serde_json::json!([
                "attested-e2ee",
                "tinfoil",
                tinfoil.config_repo,
                tinfoil.release_digest
            ])
        }
        PrivacyPolicy::Zde(zde) => serde_json::json!(["zde", zde.policy_hash]),
    };
    let canonical = serde_json::json!([
        "untethered-provider-v3",
        normalized.provider,
        normalized.endpoint,
        normalized.model,
        [
            normalized.prices.input,
            normalized.prices.output,
            normalized.prices.cache_read,
            normalized.prices.cache_write,
        ],
        normalized.minimum_charge,
        privacy_fields,
    ]);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|_| ProtocolError::Invalid("Failed to encode canonical manifest".into()))?;
    Ok(Sha256::digest(&bytes).into())
}

pub fn zde_admission_hash(manifest: &RouteManifest) -> Result<[u8; 32], ProtocolError> {
    let PrivacyPolicy::Zde(zde) = &manifest.privacy else {
        return Err(ProtocolError::Invalid("Expected a ZDE route".into()));
    };
    let mhash = hash_manifest(manifest)?;
    let policy_bytes = hex::decode(&zde.policy_hash)
        .map_err(|_| ProtocolError::Invalid("Invalid policy digest".into()))?;
    let mut hasher = Sha256::new();
    hasher.update(b"untethered-zde-admission-v2\0");
    hasher.update(mhash);
    hasher.update(policy_bytes);
    Ok(hasher.finalize().into())
}

pub fn proximus_admission_hash(manifest: &RouteManifest) -> Result<[u8; 32], ProtocolError> {
    let PrivacyPolicy::AttestedProximus(proximus) = &manifest.privacy else {
        return Err(ProtocolError::Invalid(
            "Expected an attested Proximus route".into(),
        ));
    };
    let mhash = hash_manifest(manifest)?;
    let mut hasher = Sha256::new();
    hasher.update(b"untethered-proximus-admission-v1\0");
    hasher.update(mhash);
    hasher.update(proximus.cpu.as_bytes());
    hasher.update([0u8]);
    hasher.update(
        hex::decode(&proximus.measurement)
            .map_err(|_| ProtocolError::Invalid("Invalid measurement digest".into()))?,
    );
    hasher.update(
        hex::decode(
            proximus
                .image_digest
                .strip_prefix("sha256:")
                .ok_or_else(|| ProtocolError::Invalid("Invalid image digest".into()))?,
        )
        .map_err(|_| ProtocolError::Invalid("Invalid image digest".into()))?,
    );
    hasher.update(
        hex::decode(&proximus.manifest_sha256)
            .map_err(|_| ProtocolError::Invalid("Invalid manifest_sha256".into()))?,
    );
    hasher.update(
        hex::decode(&proximus.tls_spki_sha256)
            .map_err(|_| ProtocolError::Invalid("Invalid tls_spki_sha256".into()))?,
    );
    hasher.update(
        hex::decode(&proximus.verifier_ed25519)
            .map_err(|_| ProtocolError::Invalid("Invalid verifier_ed25519".into()))?,
    );
    Ok(hasher.finalize().into())
}

fn validate_count(value: u64) -> Result<u64, ProtocolError> {
    if value > MAX_SAFE_INTEGER {
        return Err(ProtocolError::Invalid(
            "Expected a non-negative safe integer token count".into(),
        ));
    }
    Ok(value)
}

pub fn validate_usage(usage: TokenUsage) -> Result<TokenUsage, ProtocolError> {
    let input = validate_count(usage.input)?;
    let output = validate_count(usage.output)?;
    let cache_read = validate_count(usage.cache_read)?;
    let cache_write = validate_count(usage.cache_write)?;
    let total = input
        .checked_add(output)
        .and_then(|v| v.checked_add(cache_read))
        .and_then(|v| v.checked_add(cache_write))
        .ok_or_else(|| {
            ProtocolError::Invalid("Expected a non-negative safe integer token count".into())
        })?;
    validate_count(total)?;
    Ok(usage)
}

/// Pure numeric core of disjoint token pricing: sums weighted buckets before
/// applying a single ceiling division by `1_000_000`.
pub fn price_usage_units(
    input_price: u64,
    output_price: u64,
    cache_read_price: u64,
    cache_write_price: u64,
    usage: TokenUsage,
) -> Result<u64, ProtocolError> {
    validate_usage(usage)?;
    let numerator = u128::from(usage.input) * u128::from(input_price)
        + u128::from(usage.output) * u128::from(output_price)
        + u128::from(usage.cache_read) * u128::from(cache_read_price)
        + u128::from(usage.cache_write) * u128::from(cache_write_price);

    let charge = numerator.div_ceil(TOKENS_PER_MILLION);
    u64::try_from(charge).map_err(|_| ProtocolError::Range("USDC charge exceeds u64".into()))
}

/// Sum weighted buckets before rounding the final charge up to a USDC base unit.
pub fn price_usage(prices: &TokenPrices, usage: TokenUsage) -> Result<u64, ProtocolError> {
    price_usage_units(
        parse_u64_decimal(&prices.input)?,
        parse_u64_decimal(&prices.output)?,
        parse_u64_decimal(&prices.cache_read)?,
        parse_u64_decimal(&prices.cache_write)?,
        usage,
    )
}

pub fn charge_for_units(
    input_price: u64,
    output_price: u64,
    cache_read_price: u64,
    cache_write_price: u64,
    minimum_charge: u64,
    usage: TokenUsage,
) -> Result<u64, ProtocolError> {
    let metered = price_usage_units(
        input_price,
        output_price,
        cache_read_price,
        cache_write_price,
        usage,
    )?;
    if minimum_charge == 0 {
        return Err(ProtocolError::Invalid(
            "minimumCharge must be at least 1".into(),
        ));
    }
    Ok(metered.max(minimum_charge))
}

pub fn charge_for(
    prices: &TokenPrices,
    minimum_charge: &str,
    usage: TokenUsage,
) -> Result<u64, ProtocolError> {
    charge_for_units(
        parse_u64_decimal(&prices.input)?,
        parse_u64_decimal(&prices.output)?,
        parse_u64_decimal(&prices.cache_read)?,
        parse_u64_decimal(&prices.cache_write)?,
        parse_u64_decimal(minimum_charge)?,
        usage,
    )
}

pub fn encode_quote(quote: &Quote) -> WireQuote {
    WireQuote {
        usage: quote.usage,
        charge: quote.charge.to_string(),
    }
}

fn exact_keys<'a>(
    value: &'a Value,
    keys: &[&str],
) -> Result<&'a Map<String, Value>, ProtocolError> {
    let obj = value
        .as_object()
        .ok_or_else(|| ProtocolError::Invalid("Invalid provider quote".into()))?;
    if obj.len() != keys.len() || !keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(ProtocolError::Invalid("Invalid provider quote".into()));
    }
    Ok(obj)
}

fn json_safe_u64(value: &Value) -> Result<u64, ProtocolError> {
    let n = value.as_u64().ok_or_else(|| {
        ProtocolError::Invalid("Expected a non-negative safe integer token count".into())
    })?;
    if value.is_f64() {
        return Err(ProtocolError::Invalid(
            "Expected a non-negative safe integer token count".into(),
        ));
    }
    validate_count(n)
}

pub fn decode_quote(body: &Value) -> Result<Quote, ProtocolError> {
    let root = exact_keys(body, &["usage", "charge"])?;
    let buckets = exact_keys(
        &root["usage"],
        &["input", "output", "cacheRead", "cacheWrite"],
    )?;
    let usage = validate_usage(TokenUsage {
        input: json_safe_u64(&buckets["input"])?,
        output: json_safe_u64(&buckets["output"])?,
        cache_read: json_safe_u64(&buckets["cacheRead"])?,
        cache_write: json_safe_u64(&buckets["cacheWrite"])?,
    })?;
    let charge_str = root["charge"]
        .as_str()
        .ok_or_else(|| ProtocolError::Invalid("Invalid provider quote".into()))?;
    let charge = parse_u64_decimal(charge_str)?;
    Ok(Quote { usage, charge })
}

fn optional_count(value: Option<&Value>) -> Result<u64, ProtocolError> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(v) => json_safe_u64(v),
    }
}

pub fn normalize_openai_usage(value: &Value) -> Result<TokenUsage, ProtocolError> {
    let usage = value
        .as_object()
        .ok_or_else(|| ProtocolError::Invalid("Invalid usage object".into()))?;
    let responses = usage.contains_key("input_tokens");
    let raw_details = if responses {
        usage.get("input_tokens_details")
    } else {
        usage.get("prompt_tokens_details")
    };
    let details = match raw_details {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| ProtocolError::Invalid("Invalid usage object".into()))?,
        ),
    };
    let cache_read = optional_count(details.and_then(|d| d.get("cached_tokens")))?;
    let cache_write = optional_count(details.and_then(|d| d.get("cache_write_tokens")))?;
    let total_input = json_safe_u64(
        usage
            .get(if responses {
                "input_tokens"
            } else {
                "prompt_tokens"
            })
            .ok_or_else(|| ProtocolError::Invalid("Missing input tokens".into()))?,
    )?;
    let output = json_safe_u64(
        usage
            .get(if responses {
                "output_tokens"
            } else {
                "completion_tokens"
            })
            .ok_or_else(|| ProtocolError::Invalid("Missing output tokens".into()))?,
    )?;
    let input = total_input
        .checked_sub(cache_read)
        .and_then(|v| v.checked_sub(cache_write))
        .ok_or_else(|| ProtocolError::Invalid("Cached tokens exceed input tokens".into()))?;
    validate_usage(TokenUsage {
        input,
        output,
        cache_read,
        cache_write,
    })
}

pub fn normalize_anthropic_usage(value: &Value) -> Result<TokenUsage, ProtocolError> {
    let usage = value
        .as_object()
        .ok_or_else(|| ProtocolError::Invalid("Invalid usage object".into()))?;
    let input = json_safe_u64(
        usage
            .get("input_tokens")
            .ok_or_else(|| ProtocolError::Invalid("Missing input tokens".into()))?,
    )?;
    let output = json_safe_u64(
        usage
            .get("output_tokens")
            .ok_or_else(|| ProtocolError::Invalid("Missing output tokens".into()))?,
    )?;
    let cache_read = optional_count(usage.get("cache_read_input_tokens"))?;
    let cache_write = optional_count(usage.get("cache_creation_input_tokens"))?;
    validate_usage(TokenUsage {
        input,
        output,
        cache_read,
        cache_write,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_prices() -> TokenPrices {
        TokenPrices {
            input: "2500000".into(),
            output: "10000000".into(),
            cache_read: "1250000".into(),
            cache_write: "3750000".into(),
        }
    }

    fn sample_usage() -> TokenUsage {
        TokenUsage {
            input: 10,
            output: 4,
            cache_read: 5,
            cache_write: 2,
        }
    }

    fn sample_route() -> Value {
        json!({
            "version": 3,
            "provider": "11111111111111111111111111111111",
            "endpoint": "https://inference.example",
            "model": "model-1",
            "prices": {
                "input": "2500000",
                "output": "10000000",
                "cacheRead": "1250000",
                "cacheWrite": "3750000"
            },
            "minimumCharge": "50",
            "privacy": { "tier": "zde", "policyHash": "23".repeat(32) }
        })
    }

    #[test]
    fn price_and_charge_match_protocol_rules() {
        let prices = sample_prices();
        let usage = sample_usage();
        assert_eq!(price_usage(&prices, usage).unwrap(), 79);
        assert_eq!(
            price_usage(
                &TokenPrices {
                    input: "1".into(),
                    output: "1".into(),
                    cache_read: "1".into(),
                    cache_write: "1".into()
                },
                usage
            )
            .unwrap(),
            1
        );
        assert_eq!(charge_for(&prices, "100", usage).unwrap(), 100);
        assert_eq!(charge_for(&prices, "79", usage).unwrap(), 79);
        assert_eq!(charge_for(&prices, "50", usage).unwrap(), 79);
        assert!(price_usage(
            &TokenPrices {
                input: u64::MAX.to_string(),
                ..prices
            },
            TokenUsage {
                input: 2_000_000,
                ..usage
            }
        )
        .is_err());
    }

    #[test]
    fn manifest_hash_normalizes_origin_and_commits_all_fields() {
        let m1 = decode_manifest(&sample_route()).unwrap();
        let mut r2 = sample_route();
        r2["endpoint"] = json!("https://INFERENCE.example:443/");
        let m2 = decode_manifest(&r2).unwrap();
        assert_eq!(hash_manifest(&m1).unwrap(), hash_manifest(&m2).unwrap());

        let mut r3 = sample_route();
        r3["minimumCharge"] = json!("51");
        let m3 = decode_manifest(&r3).unwrap();
        assert_ne!(hash_manifest(&m1).unwrap(), hash_manifest(&m3).unwrap());
        assert_ne!(
            zde_admission_hash(&m1).unwrap(),
            zde_admission_hash(&m3).unwrap()
        );
    }

    #[test]
    fn retired_v2_and_invalid_manifests_rejected() {
        let mut v2 = sample_route();
        v2["version"] = json!(2);
        let err = decode_manifest(&v2).unwrap_err();
        assert!(err.to_string().contains("retired"));

        let mut zero_min = sample_route();
        zero_min["minimumCharge"] = json!("0");
        assert!(decode_manifest(&zero_min).is_err());

        let mut tinfoil = sample_route();
        tinfoil["privacy"] = json!({
            "tier": "attested-e2ee",
            "backend": "tinfoil",
            "configRepo": "provider/router",
            "releaseDigest": "45".repeat(32)
        });
        assert!(decode_manifest(&tinfoil).is_ok());

        let mut proximus = sample_route();
        proximus["privacy"] = json!({
            "tier": "attested-e2ee",
            "backend": "proximus",
            "cpu": "sev-snp",
            "measurement": "ab".repeat(48),
            "imageDigest": format!("sha256:{}", "11".repeat(32)),
            "manifestSha256": "22".repeat(32),
            "tlsSpkiSha256": "33".repeat(32),
            "verifierEd25519": "44".repeat(32)
        });
        let m_prox = decode_manifest(&proximus).unwrap();
        assert_eq!(m_prox.privacy.tier(), "attested-e2ee");
        let h1 = proximus_admission_hash(&m_prox).unwrap();
        let mut proximus2 = proximus.clone();
        proximus2["privacy"]["measurement"] = json!("cd".repeat(48));
        let m_prox2 = decode_manifest(&proximus2).unwrap();
        assert_ne!(
            hash_manifest(&m_prox).unwrap(),
            hash_manifest(&m_prox2).unwrap()
        );
        assert_ne!(h1, proximus_admission_hash(&m_prox2).unwrap());
        let mut bad_cpu = proximus.clone();
        bad_cpu["privacy"]["cpu"] = json!("sgx");
        assert!(decode_manifest(&bad_cpu).is_err());

        // Cross-language golden vector matching TypeScript `hashManifest` and `proximusAdmissionHash`.
        let golden = decode_manifest(&json!({
            "version": 3,
            "provider": "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM",
            "endpoint": "https://gpu-01.proximus.sh/",
            "model": "proxy-v4.1-flash",
            "prices": { "input": "1000", "output": "2000", "cacheRead": "50", "cacheWrite": "100" },
            "minimumCharge": "500",
            "privacy": {
                "tier": "attested-e2ee",
                "backend": "proximus",
                "cpu": "sev-snp",
                "measurement": "ab".repeat(48),
                "imageDigest": format!("sha256:{}", "11".repeat(32)),
                "manifestSha256": "22".repeat(32),
                "tlsSpkiSha256": "33".repeat(32),
                "verifierEd25519": "44".repeat(32)
            }
        }))
        .unwrap();
        assert_eq!(
            hex::encode(hash_manifest(&golden).unwrap()),
            "bc49e32d395208f6ca775dcc346d7600e62933700f20a9be6528fc659a803836"
        );
        assert_eq!(
            hex::encode(proximus_admission_hash(&golden).unwrap()),
            "0a4011ab4618f229abae860737acde304bd310fadc0c62da6673dcbe01bc8922"
        );
    }

    #[test]
    fn quote_and_usage_normalization() {
        let q = Quote {
            usage: sample_usage(),
            charge: 123,
        };
        let encoded = serde_json::to_value(encode_quote(&q)).unwrap();
        assert_eq!(decode_quote(&encoded).unwrap(), q);

        assert_eq!(
            normalize_openai_usage(&json!({
                "input_tokens": 17,
                "output_tokens": 4,
                "input_tokens_details": { "cached_tokens": 5, "cache_write_tokens": 2 }
            }))
            .unwrap(),
            sample_usage()
        );
        assert_eq!(
            normalize_anthropic_usage(&json!({
                "input_tokens": 10,
                "output_tokens": 4,
                "cache_read_input_tokens": 5,
                "cache_creation_input_tokens": 2
            }))
            .unwrap(),
            sample_usage()
        );
    }
}
