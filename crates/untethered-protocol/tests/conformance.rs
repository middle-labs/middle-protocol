use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use untethered_protocol::{
    bucket_timestamp_5m, charge_for, decode_manifest, decode_trust_receipt_v1,
    encode_voucher_message, hash_manifest, intent_bytes, is_valid_timestamp_bucket_5m,
    parse_solana_address, parse_u64_decimal, price_usage, verify_trust_receipt_v1,
    verify_trust_receipt_v1_str, zde_admission_hash, SpendIntent, TokenPrices, TokenUsage,
    TrustAttestationKind, R2_FORBIDDEN_TERMS,
};

const FIXTURE_JSON: &str = include_str!("../../../fixtures/protocol-conformance.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConformanceFixture {
    manifests: Vec<ManifestVector>,
    pricing: Vec<PricingVector>,
    vouchers: Vec<VoucherVector>,
    spend_intents: Vec<SpendIntentVector>,
    trust_receipts: TrustReceiptsFixture,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustReceiptsFixture {
    timestamp_buckets: Vec<TimestampBucketVector>,
    valid: Vec<ValidTrustReceiptVector>,
    invalid: Vec<InvalidTrustReceiptVector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimestampBucketVector {
    name: String,
    unix_seconds: u64,
    expected_bucket: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidTrustReceiptVector {
    name: String,
    expected_tier: String,
    expected_hardware_attested: bool,
    expected_verification_level: String,
    receipt: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InvalidTrustReceiptVector {
    name: String,
    reason: String,
    receipt: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestVector {
    name: String,
    manifest: Value,
    expected_manifest_hash_hex: String,
    expected_zde_admission_hash_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PricingVector {
    name: String,
    prices: TokenPrices,
    minimum_charge: String,
    usage: TokenUsage,
    expected_metered_units: String,
    expected_charge_units: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VoucherVector {
    name: String,
    chain_genesis: String,
    program: String,
    channel: String,
    channel_id_hex: String,
    cumulative: String,
    expected_message_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpendIntentVector {
    name: String,
    intent: SpendIntent,
    expected_canonical_json: String,
    expected_sha256_hex: String,
}

fn load_fixture() -> ConformanceFixture {
    serde_json::from_str(FIXTURE_JSON).expect("valid fixtures/protocol-conformance.json")
}

#[test]
fn manifest_and_zde_admission_hashes_match_shared_vectors() {
    let fixture = load_fixture();
    assert!(!fixture.manifests.is_empty());
    for case in fixture.manifests {
        let decoded = decode_manifest(&case.manifest)
            .unwrap_or_else(|e| panic!("manifest vector {} failed decode: {e}", case.name));
        let digest = hash_manifest(&decoded)
            .unwrap_or_else(|e| panic!("manifest vector {} failed hash: {e}", case.name));
        assert_eq!(
            hex::encode(digest),
            case.expected_manifest_hash_hex,
            "manifest hash mismatch for {}",
            case.name
        );
        if let Some(expected_zde) = case.expected_zde_admission_hash_hex {
            let zde = zde_admission_hash(&decoded)
                .unwrap_or_else(|e| panic!("zde vector {} failed: {e}", case.name));
            assert_eq!(
                hex::encode(zde),
                expected_zde,
                "zde admission hash mismatch for {}",
                case.name
            );
        }
    }
}

#[test]
fn disjoint_pricing_and_minimum_charge_match_shared_vectors() {
    let fixture = load_fixture();
    assert!(!fixture.pricing.is_empty());
    for case in fixture.pricing {
        let metered = price_usage(&case.prices, case.usage)
            .unwrap_or_else(|e| panic!("pricing vector {} failed price_usage: {e}", case.name));
        let expected_metered = parse_u64_decimal(&case.expected_metered_units).unwrap();
        assert_eq!(
            metered, expected_metered,
            "metered units mismatch for {}",
            case.name
        );

        let charged = charge_for(&case.prices, &case.minimum_charge, case.usage)
            .unwrap_or_else(|e| panic!("pricing vector {} failed charge_for: {e}", case.name));
        let expected_charged = parse_u64_decimal(&case.expected_charge_units).unwrap();
        assert_eq!(
            charged, expected_charged,
            "charge units mismatch for {}",
            case.name
        );
    }
}

#[test]
fn voucher_preimages_match_shared_vectors() {
    let fixture = load_fixture();
    assert!(!fixture.vouchers.is_empty());
    for case in fixture.vouchers {
        let chain_genesis = parse_solana_address(&case.chain_genesis).unwrap();
        let program = parse_solana_address(&case.program).unwrap();
        let channel = parse_solana_address(&case.channel).unwrap();
        let channel_id: [u8; 32] = hex::decode(&case.channel_id_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let cumulative = parse_u64_decimal(&case.cumulative).unwrap();
        let msg =
            encode_voucher_message(&chain_genesis, &program, &channel, &channel_id, cumulative);
        assert_eq!(
            hex::encode(msg),
            case.expected_message_hex,
            "voucher preimage mismatch for {}",
            case.name
        );
    }
}

#[test]
fn spend_intent_canonical_bytes_match_shared_vectors() {
    let fixture = load_fixture();
    assert!(!fixture.spend_intents.is_empty());
    for case in fixture.spend_intents {
        let bytes = intent_bytes(&case.intent)
            .unwrap_or_else(|e| panic!("spend intent vector {} failed: {e}", case.name));
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            case.expected_canonical_json,
            "spend intent JSON mismatch for {}",
            case.name
        );
        let digest = hex::encode(Sha256::digest(&bytes));
        assert_eq!(
            digest, case.expected_sha256_hex,
            "spend intent sha256 mismatch for {}",
            case.name
        );
    }
}

#[test]
fn trust_receipt_timestamp_buckets_and_vectors_match_shared_conformance() {
    let fixture = load_fixture();
    assert!(!fixture.trust_receipts.timestamp_buckets.is_empty());
    for bucket_case in &fixture.trust_receipts.timestamp_buckets {
        let actual = bucket_timestamp_5m(bucket_case.unix_seconds).unwrap_or_else(|e| {
            panic!("timestamp bucket {} failed: {e}", bucket_case.name);
        });
        assert_eq!(
            actual, bucket_case.expected_bucket,
            "bucket mismatch for {}",
            bucket_case.name
        );
        assert!(
            is_valid_timestamp_bucket_5m(&actual),
            "expected valid 5m bucket for {}",
            bucket_case.name
        );
    }

    assert!(!fixture.trust_receipts.valid.is_empty());
    for valid_case in &fixture.trust_receipts.valid {
        let receipt = decode_trust_receipt_v1(&valid_case.receipt).unwrap_or_else(|e| {
            panic!("valid trust receipt {} failed decode: {e}", valid_case.name);
        });
        let verified = verify_trust_receipt_v1(&receipt).unwrap_or_else(|e| {
            panic!("valid trust receipt {} failed verify: {e}", valid_case.name);
        });
        assert_eq!(
            verified.tier, valid_case.expected_tier,
            "{}",
            valid_case.name
        );
        assert_eq!(
            verified.hardware_attested, valid_case.expected_hardware_attested,
            "{}",
            valid_case.name
        );
        let expected_kind = match valid_case.expected_verification_level.as_str() {
            "hardware-attested-tee" => TrustAttestationKind::HardwareAttestedTee,
            "policy-claim-only" => TrustAttestationKind::PolicyClaim,
            other => panic!("unexpected verification level {other}"),
        };
        assert_eq!(
            verified.attestation_kind, expected_kind,
            "{}",
            valid_case.name
        );

        let serialized = serde_json::to_string(&receipt).unwrap();
        let serialized_lower = serialized.to_ascii_lowercase();
        for term in R2_FORBIDDEN_TERMS {
            assert!(
                !serialized_lower.contains(term),
                "valid trust receipt {} leaked R2 term {term}",
                valid_case.name
            );
        }
        let round_trip = verify_trust_receipt_v1_str(&serialized).unwrap_or_else(|e| {
            panic!("round-trip trust receipt {} failed: {e}", valid_case.name);
        });
        assert_eq!(round_trip.receipt, receipt, "{}", valid_case.name);
    }

    assert!(fixture.trust_receipts.invalid.len() >= 20);
    for invalid_case in &fixture.trust_receipts.invalid {
        let err = decode_trust_receipt_v1(&invalid_case.receipt).expect_err(&format!(
            "invalid trust receipt {} ({}) unexpectedly passed",
            invalid_case.name, invalid_case.reason
        ));
        let err_lower = err.to_string().to_ascii_lowercase();
        for term in R2_FORBIDDEN_TERMS {
            assert!(
                !err_lower.contains(term),
                "error for {} leaked R2 term {term}: {err}",
                invalid_case.name
            );
        }
    }
}
