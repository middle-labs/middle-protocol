use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::ProtocolError;

// Missing PQ fields mean legacy. Explicit null is a malformed proof.
fn pq_field<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

pub const VOUCHER_LENGTH: usize = 156;
pub const VOUCHER_DOMAIN: [u8; 20] = *b"INFERENCE_CHANNEL_V2";
pub const PQ_CHANNEL_DOMAIN: &[u8] = b"UNTETHERED_PQ_CHANNEL_V2\0";

/// Derives a cluster- and post-quantum-bound `Channel.channel_id` commitment pinning the
/// cluster genesis hash and buyer's ML-DSA-87 public key immutably into `Channel.channel_id`:
/// `SHA-256("UNTETHERED_PQ_CHANNEL_V2\0" || chain_genesis || pq_public_key_raw || salt)`.
pub fn derive_pq_channel_id(
    chain_genesis: &[u8; 32],
    pq_public_key_raw: &[u8],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PQ_CHANNEL_DOMAIN);
    hasher.update(chain_genesis);
    hasher.update(pq_public_key_raw);
    hasher.update(salt);
    hasher.finalize().into()
}

pub const ROUTER_START_PATH: &str = "/v1/router/start";
pub const ROUTER_RELEASE_PATH: &str = "/v1/router/release";
pub const ROUTER_STREAM_PATH: &str = "/v1/router/stream";
pub const CUMULATIVE_HEADER: &str = "x-router-cumulative";
pub const PAID_PATHS: [&str; 3] = ["/v1/messages", "/v1/chat/completions", "/v1/responses"];

/// Encodes the exact 156-byte voucher preimage verified by `programs/inference_marketplace/src/voucher_format.rs`.
pub fn encode_voucher_message(
    chain_genesis: &[u8; 32],
    program: &[u8; 32],
    channel: &[u8; 32],
    channel_id: &[u8; 32],
    cumulative: u64,
) -> [u8; VOUCHER_LENGTH] {
    let mut message = [0u8; VOUCHER_LENGTH];
    message[..20].copy_from_slice(&VOUCHER_DOMAIN);
    message[20..52].copy_from_slice(chain_genesis);
    message[52..84].copy_from_slice(program);
    message[84..116].copy_from_slice(channel);
    message[116..148].copy_from_slice(channel_id);
    message[148..].copy_from_slice(&cumulative.to_le_bytes());
    message
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendIntent {
    pub network: String,
    pub program: String,
    pub channel: String,
    pub manifest_hash: String,
    pub nonce: String,
    pub path: String,
    pub baseline: String,
    pub max_charge: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedIntent {
    pub network: String,
    pub program: String,
    pub channel: String,
    pub manifest_hash: String,
    pub nonce: String,
    pub path: String,
    pub baseline: String,
    pub max_charge: String,
    pub expires_at: u64,
    pub signature: String,
    /// Optional base64-encoded raw ML-DSA-87 public key committed in `Channel.channel_id`.
    #[serde(
        default,
        deserialize_with = "pq_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_public_key: Option<String>,
    /// Optional 64-char lowercase hex 32-byte salt used to derive `Channel.channel_id`.
    #[serde(
        default,
        deserialize_with = "pq_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_salt: Option<String>,
    /// Optional base64-encoded ML-DSA-87 co-signature over `intent_bytes`.
    #[serde(
        default,
        deserialize_with = "pq_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_signature: Option<String>,
}

impl SignedIntent {
    pub fn as_spend_intent(&self) -> SpendIntent {
        SpendIntent {
            network: self.network.clone(),
            program: self.program.clone(),
            channel: self.channel.clone(),
            manifest_hash: self.manifest_hash.clone(),
            nonce: self.nonce.clone(),
            path: self.path.clone(),
            baseline: self.baseline.clone(),
            max_charge: self.max_charge.clone(),
            expires_at: self.expires_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Voucher {
    pub cumulative_units: String,
    pub signature: String,
    /// Optional base64-encoded ML-DSA-87 co-signature over the 156-byte `encode_voucher_message`.
    #[serde(
        default,
        deserialize_with = "pq_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_signature: Option<String>,
}

/// Canonical JSON bytes signed by the buyer for `SpendIntent`, matching `@untethered-router/client`.
pub fn intent_bytes(intent: &SpendIntent) -> Result<Vec<u8>, ProtocolError> {
    let array = serde_json::json!([
        "UNTETHERED_ROUTER_SPEND_INTENT_V2",
        intent.network,
        intent.program,
        intent.channel,
        intent.manifest_hash,
        intent.nonce,
        intent.path,
        intent.baseline,
        intent.max_charge,
        intent.expires_at,
    ]);
    serde_json::to_vec(&array)
        .map_err(|_| ProtocolError::Invalid("Failed to encode spend intent".into()))
}

pub fn decode_signature_base64(encoded: &str) -> Result<[u8; 64], ProtocolError> {
    if encoded.len() != 88 || !encoded.ends_with("==") {
        return Err(ProtocolError::Invalid(
            "Invalid Ed25519 signature format".into(),
        ));
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| ProtocolError::Invalid("Invalid Ed25519 signature format".into()))?;
    if decoded.len() != 64 || BASE64.encode(&decoded) != encoded {
        return Err(ProtocolError::Invalid(
            "Invalid Ed25519 signature format".into(),
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn sign_ed25519(secret_key_bytes: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let signing_key = SigningKey::from_bytes(secret_key_bytes);
    signing_key.sign(message).to_bytes()
}

pub fn verify_ed25519(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying_key.verify_strict(message, &sig).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncrementClaim {
    pub baseline: u64,
    pub max_charge: u64,
    pub amount: u64,
    pub cumulative: u64,
    pub paid: u64,
    pub deposit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncrementVerdict {
    Ok,
    Refused { recorded: Option<u64> },
}

/// Exact money rules for one voucher, matching `apps/api/src/increment.ts`.
pub fn judge_increment(claim: IncrementClaim) -> IncrementVerdict {
    let cap_end = match claim.baseline.checked_add(claim.max_charge) {
        Some(v) => v,
        None => return IncrementVerdict::Refused { recorded: None },
    };
    if claim.amount == 0 || cap_end > claim.deposit {
        return IncrementVerdict::Refused { recorded: None };
    }
    if claim.cumulative <= claim.baseline || claim.cumulative > cap_end {
        return IncrementVerdict::Refused { recorded: None };
    }
    let expected = claim.paid.checked_add(claim.amount);
    if claim.paid < claim.baseline || expected != Some(claim.cumulative) {
        return IncrementVerdict::Refused {
            recorded: Some(claim.paid),
        };
    }
    IncrementVerdict::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voucher_message_layout_matches_anchor_program() {
        let msg = encode_voucher_message(
            &[9; 32],
            &[1; 32],
            &[2; 32],
            &[3; 32],
            0x0102_0304_0506_0708,
        );
        assert_eq!(msg.len(), 156);
        assert_eq!(&msg[..20], b"INFERENCE_CHANNEL_V2");
        assert_eq!(&msg[20..52], &[9; 32]);
        assert_eq!(&msg[52..84], &[1; 32]);
        assert_eq!(&msg[84..116], &[2; 32]);
        assert_eq!(&msg[116..148], &[3; 32]);
        assert_eq!(&msg[148..], &[8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn ed25519_sign_and_verify_round_trip() {
        let secret = [7u8; 32];
        let pubkey = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        let msg = b"hello untethered";
        let sig = sign_ed25519(&secret, msg);
        assert!(verify_ed25519(&pubkey, msg, &sig));
        assert!(!verify_ed25519(&pubkey, b"tampered", &sig));
    }

    #[test]
    fn ed25519_rejects_small_order_points() {
        // Identity point compressed in Edwards25519 is [1, 0, ..., 0].
        // With A = O, R = O, s = 0, non-strict verify() passes because -k*O + 0*B == O,
        // while Solana's on-chain Ed25519 precompile (verify_strict) rejects it.
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity_point);
        assert!(!verify_ed25519(&identity_point, b"voucher", &sig));
    }

    #[test]
    fn judge_increment_matches_ts_rules() {
        assert_eq!(
            judge_increment(IncrementClaim {
                baseline: 0,
                max_charge: 10,
                amount: 5,
                cumulative: 5,
                paid: 0,
                deposit: 100
            }),
            IncrementVerdict::Ok
        );
        assert_eq!(
            judge_increment(IncrementClaim {
                baseline: 0,
                max_charge: 10,
                amount: 5,
                cumulative: 5,
                paid: 5,
                deposit: 100
            }),
            IncrementVerdict::Refused { recorded: Some(5) }
        );
        assert_eq!(
            judge_increment(IncrementClaim {
                baseline: 0,
                max_charge: 10,
                amount: 0,
                cumulative: 5,
                paid: 0,
                deposit: 100
            }),
            IncrementVerdict::Refused { recorded: None }
        );
    }
}
