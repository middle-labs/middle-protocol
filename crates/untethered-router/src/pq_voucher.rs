use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use untethered_protocol::{derive_pq_channel_id, SignedIntent, Voucher};

/// Raw public key length of NIST FIPS 204 ML-DSA-87 (Category 5).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// Signature length of NIST FIPS 204 ML-DSA-87 (Category 5).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Returns true when `ROUTER_REQUIRE_PQ_VOUCHERS` enforces ML-DSA-87 voucher co-signatures.
pub fn require_pq_vouchers_from_env() -> bool {
    untethered_nitro::pq::required_from_env("ROUTER_REQUIRE_PQ_VOUCHERS").unwrap_or(true)
}

/// Buyer-side NIST FIPS 204 ML-DSA-87 co-signer bound to `Channel.channel_id`.
#[derive(Clone)]
pub struct PqVoucherSigner {
    key_pair: Arc<PqdsaKeyPair>,
    salt: [u8; 32],
    channel_id: [u8; 32],
    public_key_b64: String,
    salt_hex: String,
}

impl PqVoucherSigner {
    /// Generates a fresh ephemeral ML-DSA-87 keypair and 32-byte salt, deriving the
    /// cluster-bound `Channel.channel_id` commitment to pass to `open_channel`.
    pub fn generate(chain_genesis: [u8; 32]) -> Result<Self, String> {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| "Failed to generate ML-DSA-87 keypair".to_string())?;
        let mut salt = [0u8; 32];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| "Failed to generate PQ channel salt".to_string())?;
        Self::from_parts(chain_genesis, key_pair, salt)
    }

    /// Loads a persisted PKCS#8 ML-DSA-87 private key (DER) and 32-byte salt.
    pub fn from_pkcs8_der_and_salt(
        chain_genesis: [u8; 32],
        pkcs8_der: &[u8],
        salt: [u8; 32],
    ) -> Result<Self, String> {
        let key_pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8_der)
            .map_err(|_| "Invalid ML-DSA-87 PKCS#8 private key".to_string())?;
        Self::from_parts(chain_genesis, key_pair, salt)
    }

    /// Loads an ML-DSA-87 private key from a `0600` PEM file and 64-char hex salt.
    pub fn from_pem_file_and_salt_hex(
        chain_genesis: [u8; 32],
        path: &str,
        salt_hex: &str,
    ) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|_| "Failed to inspect PQ voucher key file".to_string())?;
        if !meta.is_file() || meta.len() > 16_384 {
            return Err("Invalid PQ voucher key file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err("PQ voucher key file permissions are too open (expected 0600)".into());
            }
        }
        let salt = decode_salt_hex(salt_hex)?;
        let pem = zeroize::Zeroizing::new(
            std::fs::read(path).map_err(|_| "Failed to read PQ voucher key file".to_string())?,
        );
        let mut cur = std::io::Cursor::new(pem.as_slice());
        let key = rustls_pemfile::private_key(&mut cur)
            .map_err(|_| "Invalid PQ voucher key PEM".to_string())?
            .ok_or_else(|| "Missing PQ voucher private key in PEM".to_string())?;
        Self::from_pkcs8_der_and_salt(chain_genesis, key.secret_der(), salt)
    }

    fn from_parts(
        chain_genesis: [u8; 32],
        key_pair: PqdsaKeyPair,
        salt: [u8; 32],
    ) -> Result<Self, String> {
        let pub_bytes = key_pair.public_key().as_ref();
        if pub_bytes.len() != ML_DSA_87_PUBLIC_KEY_LEN {
            return Err("Unexpected ML-DSA-87 public key length".into());
        }
        let channel_id = derive_pq_channel_id(&chain_genesis, pub_bytes, &salt);
        let public_key_b64 = BASE64.encode(pub_bytes);
        let salt_hex = hex::encode(salt);
        Ok(Self {
            key_pair: Arc::new(key_pair),
            salt,
            channel_id,
            public_key_b64,
            salt_hex,
        })
    }

    pub fn channel_id(&self) -> [u8; 32] {
        self.channel_id
    }

    pub fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    pub fn salt_hex(&self) -> &str {
        &self.salt_hex
    }

    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, String> {
        self.key_pair
            .to_pkcs8v1()
            .map(|d| d.as_ref().to_vec())
            .map_err(|_| "Failed to serialize ML-DSA-87 keypair".to_string())
    }

    pub fn sign_base64(&self, message: &[u8]) -> Result<String, String> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
        let written = self
            .key_pair
            .sign(message, &mut sig)
            .map_err(|_| "ML-DSA-87 signing failed".to_string())?;
        if written != ML_DSA_87_SIGNATURE_LEN {
            return Err("Unexpected ML-DSA-87 signature length".into());
        }
        Ok(BASE64.encode(&sig))
    }
}

fn decode_salt_hex(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Invalid PQ channel salt hex".into());
    }
    let decoded = hex::decode(raw).map_err(|_| "Invalid PQ channel salt hex".to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn decode_exact_b64(encoded: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    if encoded.len() != expected_len.div_ceil(3) * 4 {
        return Err("Invalid PQ field length".into());
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| "Invalid base64 PQ field".to_string())?;
    if decoded.len() != expected_len || BASE64.encode(&decoded) != encoded {
        return Err("Invalid PQ field length or canonical base64".into());
    }
    Ok(decoded)
}

/// Verifies ML-DSA-87 co-signatures and on-chain `Channel.channel_id` binding for a
/// `(SignedIntent, Voucher)` pair.
///
/// - When `require_pq` is `false` and no PQ field is present on either `intent` or `voucher`,
///   allows legacy Ed25519-only channels.
/// - Whenever `require_pq` is `true` OR any PQ field is present on `intent`/`voucher`,
///   requires ALL FOUR fields (`intent.pq_public_key`, `intent.pq_salt`, `intent.pq_signature`,
///   `voucher.pq_signature`) to be valid and bound to `on_chain_channel_id`.
pub fn verify_pq_voucher_cosignatures(
    chain_genesis: &[u8; 32],
    on_chain_channel_id: &[u8; 32],
    intent: &SignedIntent,
    intent_msg: &[u8],
    voucher: &Voucher,
    voucher_msg: &[u8],
    require_pq: bool,
) -> Result<(), String> {
    let any_pq = intent.pq_public_key.is_some()
        || intent.pq_salt.is_some()
        || intent.pq_signature.is_some()
        || voucher.pq_signature.is_some();

    if !require_pq && !any_pq {
        return Ok(());
    }

    let pk_b64 = intent
        .pq_public_key
        .as_deref()
        .ok_or_else(|| "Missing ML-DSA-87 public key on spend intent".to_string())?;
    let salt_hex = intent
        .pq_salt
        .as_deref()
        .ok_or_else(|| "Missing PQ channel salt on spend intent".to_string())?;
    let intent_pq_sig_b64 = intent
        .pq_signature
        .as_deref()
        .ok_or_else(|| "Missing ML-DSA-87 signature on spend intent".to_string())?;
    let voucher_pq_sig_b64 = voucher
        .pq_signature
        .as_deref()
        .ok_or_else(|| "Missing ML-DSA-87 co-signature on voucher".to_string())?;

    let pk_bytes = decode_exact_b64(pk_b64, ML_DSA_87_PUBLIC_KEY_LEN)?;
    let salt = decode_salt_hex(salt_hex)?;
    let expected_channel_id = derive_pq_channel_id(chain_genesis, &pk_bytes, &salt);
    if &expected_channel_id != on_chain_channel_id {
        return Err("ML-DSA-87 public key does not match on-chain Channel.channel_id".into());
    }

    let intent_sig = decode_exact_b64(intent_pq_sig_b64, ML_DSA_87_SIGNATURE_LEN)?;
    let voucher_sig = decode_exact_b64(voucher_pq_sig_b64, ML_DSA_87_SIGNATURE_LEN)?;

    let verifier = UnparsedPublicKey::new(&ML_DSA_87, pk_bytes);
    verifier
        .verify(intent_msg, &intent_sig)
        .map_err(|_| "Invalid ML-DSA-87 spend intent signature".to_string())?;
    verifier
        .verify(voucher_msg, &voucher_sig)
        .map_err(|_| "Invalid ML-DSA-87 voucher co-signature".to_string())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use untethered_protocol::{encode_voucher_message, intent_bytes, SpendIntent};

    fn sample_intent() -> SpendIntent {
        SpendIntent {
            network: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG".into(),
            program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP".into(),
            channel: "11111111111111111111111111111111".into(),
            manifest_hash: "aa".repeat(32),
            nonce: "nonce-1".into(),
            path: "/v1/messages".into(),
            baseline: "0".into(),
            max_charge: "50000".into(),
            expires_at: 9_999_999_999_000,
        }
    }

    #[test]
    fn ml_dsa_87_cosignatures_bind_to_channel_id_and_reject_forgeries() {
        let chain_genesis = [0xce; 32];
        let signer = PqVoucherSigner::generate(chain_genesis).unwrap();
        let channel_id = signer.channel_id();
        let program_id = [1u8; 32];
        let channel_key = [2u8; 32];

        let spend = sample_intent();
        let intent_msg = intent_bytes(&spend).unwrap();
        let voucher_msg =
            encode_voucher_message(&chain_genesis, &program_id, &channel_key, &channel_id, 2000);

        let intent_pq_sig = signer.sign_base64(&intent_msg).unwrap();
        let voucher_pq_sig = signer.sign_base64(&voucher_msg).unwrap();

        let signed_intent = SignedIntent {
            network: spend.network.clone(),
            program: spend.program.clone(),
            channel: spend.channel.clone(),
            manifest_hash: spend.manifest_hash.clone(),
            nonce: spend.nonce.clone(),
            path: spend.path.clone(),
            baseline: spend.baseline.clone(),
            max_charge: spend.max_charge.clone(),
            expires_at: spend.expires_at,
            signature: "A".repeat(86) + "==",
            pq_public_key: Some(signer.public_key_b64().to_string()),
            pq_salt: Some(signer.salt_hex().to_string()),
            pq_signature: Some(intent_pq_sig),
        };
        let voucher = Voucher {
            cumulative_units: "2000".into(),
            signature: "B".repeat(86) + "==",
            pq_signature: Some(voucher_pq_sig),
        };

        // 1. Valid ML-DSA-87 co-signed intent + voucher passes under both strict and optional modes.
        verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &signed_intent,
            &intent_msg,
            &voucher,
            &voucher_msg,
            true,
        )
        .unwrap();

        // Cross-cluster genesis mismatch MUST fail closed.
        assert!(verify_pq_voucher_cosignatures(
            &[0x45; 32],
            &channel_id,
            &signed_intent,
            &intent_msg,
            &voucher,
            &voucher_msg,
            true,
        )
        .is_err());

        // 2. Tampered cumulative amount fails ML-DSA-87 verification even if Ed25519 were forged.
        let forged_voucher_msg = encode_voucher_message(
            &chain_genesis,
            &program_id,
            &channel_key,
            &channel_id,
            999_999,
        );
        assert!(verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &signed_intent,
            &intent_msg,
            &voucher,
            &forged_voucher_msg,
            true,
        )
        .is_err());

        // 3. Attacker substituting their own ML-DSA-87 key fails Channel.channel_id binding!
        let attacker = PqVoucherSigner::generate(chain_genesis).unwrap();
        let mut swapped_intent = signed_intent.clone();
        swapped_intent.pq_public_key = Some(attacker.public_key_b64().to_string());
        swapped_intent.pq_salt = Some(attacker.salt_hex().to_string());
        swapped_intent.pq_signature = Some(attacker.sign_base64(&intent_msg).unwrap());
        let mut swapped_voucher = voucher.clone();
        swapped_voucher.pq_signature = Some(attacker.sign_base64(&voucher_msg).unwrap());
        assert!(verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &swapped_intent,
            &intent_msg,
            &swapped_voucher,
            &voucher_msg,
            false,
        )
        .is_err());

        // 4. Legacy Ed25519-only voucher rejected when require_pq=true, allowed when require_pq=false.
        let legacy_intent = SignedIntent {
            pq_public_key: None,
            pq_salt: None,
            pq_signature: None,
            ..signed_intent.clone()
        };
        let legacy_voucher = Voucher {
            pq_signature: None,
            ..voucher.clone()
        };
        assert!(verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &legacy_intent,
            &intent_msg,
            &legacy_voucher,
            &voucher_msg,
            true,
        )
        .is_err());
        verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &legacy_intent,
            &intent_msg,
            &legacy_voucher,
            &voucher_msg,
            false,
        )
        .unwrap();

        // 5. Partial downgrade (intent has PQ key, voucher omits pq_signature) MUST fail even when require_pq=false.
        assert!(verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &signed_intent,
            &intent_msg,
            &legacy_voucher,
            &voucher_msg,
            false,
        )
        .is_err());

        // 6. Round-trip PKCS#8 serialization preserves exact key & channel_id.
        let der = signer.to_pkcs8_der().unwrap();
        let reloaded =
            PqVoucherSigner::from_pkcs8_der_and_salt(chain_genesis, &der, *signer.salt()).unwrap();
        assert_eq!(reloaded.channel_id(), channel_id);
        let sig2 = reloaded.sign_base64(&voucher_msg).unwrap();
        let v2 = Voucher {
            pq_signature: Some(sig2),
            ..voucher
        };
        verify_pq_voucher_cosignatures(
            &chain_genesis,
            &channel_id,
            &signed_intent,
            &intent_msg,
            &v2,
            &voucher_msg,
            true,
        )
        .unwrap();
    }
}
