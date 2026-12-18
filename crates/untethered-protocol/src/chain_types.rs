use std::collections::{HashMap, HashSet};

use borsh::BorshDeserialize;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::manifest::{
    hash_manifest, parse_solana_address, proximus_admission_hash, zde_admission_hash,
    PrivacyPolicy, ProtocolError, RouteManifest,
};

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
pub const REDEMPTION_BUFFER_SECS: i64 = 60;
pub const MAX_LABELS: usize = 16;
pub const MAX_GRANTS: usize = 8;
pub const LABEL_NAME_LEN: usize = 16;
pub const LABEL_MEANING_LEN: usize = 64;

/// Anchor 8-byte account discriminator: `sha256("account:<Name>")[..8]`.
pub fn account_discriminator(name: &str) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(b"account:");
    hasher.update(name.as_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

pub fn decode_anchor_account<T: BorshDeserialize>(
    account_name: &str,
    data: &[u8],
) -> Result<T, ProtocolError> {
    if data.len() < 8 {
        return Err(ProtocolError::Invalid("Account data too short".into()));
    }
    let expected = account_discriminator(account_name);
    if data[..8] != expected {
        return Err(ProtocolError::Invalid(format!(
            "Account discriminator mismatch for {account_name}"
        )));
    }
    let mut slice = &data[8..];
    T::deserialize(&mut slice).map_err(|e| {
        ProtocolError::Invalid(format!("Failed to decode {account_name} account: {e}"))
    })
}

/// Derives a Solana Program Derived Address matching `Pubkey::find_program_address`.
pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> ([u8; 32], u8) {
    for bump in (0u8..=255).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let candidate: [u8; 32] = hasher.finalize().into();
        // A valid PDA must NOT lie on the Ed25519 curve.
        if VerifyingKey::from_bytes(&candidate).is_err() {
            return (candidate, bump);
        }
    }
    unreachable!("Unable to find a viable program address bump seed")
}

pub fn config_pda(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"config"], program_id).0
}

pub fn governance_pda(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"governance"], program_id).0
}

pub fn pq_guard_pda(program_id: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"pq_guard"], program_id).0
}

pub fn provider_pda(program_id: &[u8; 32], provider: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"provider", provider], program_id).0
}

pub fn trust_pda(program_id: &[u8; 32], provider: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"trust", provider], program_id).0
}

pub fn stats_pda(program_id: &[u8; 32], provider: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"stats", provider], program_id).0
}

pub fn allowed_mint_pda(program_id: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"mint", mint], program_id).0
}

pub fn provider_payout_pda(program_id: &[u8; 32], provider: &[u8; 32]) -> [u8; 32] {
    find_program_address(&[b"payout", provider], program_id).0
}

pub fn label_pda(program_id: &[u8; 32], name: &str) -> Result<[u8; 32], ProtocolError> {
    parse_label_name(name)?;
    let mut padded = [0u8; LABEL_NAME_LEN];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    Ok(find_program_address(&[b"label", &padded], program_id).0)
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct Config {
    pub version: u8,
    pub admin: [u8; 32],
    pub guardian: [u8; 32],
    pub verifier: [u8; 32],
    pub treasury: [u8; 32],
    pub mint: [u8; 32],
    pub verifier_epoch: u64,
    pub fee_bps: u16,
    pub pending_fee_bps: u16,
    pub fee_activates_at: i64,
    pub paused: bool,
    pub curator: [u8; 32],
    pub curator_epoch: u64,
    pub label_count: u8,
    pub max_channel_deposit: u64,
    pub window_inflow_cap: u64,
    pub window_duration_secs: i64,
    pub window_started_at: i64,
    pub window_inflow_used: u64,
    pub pq_guard_enabled: bool,
    pub _reserved: [u8; 15],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct PqGuard {
    pub version: u8,
    pub enabled: bool,
    pub tree_height: u8,
    pub epoch: u64,
    pub action_nonce: u64,
    pub merkle_root: [u8; 32],
    pub pub_seed: [u8; 32],
    pub used_bitmap: [u8; 128],
    pub approved_action_hash: [u8; 32],
    pub approved_expires_at: i64,
    pub chain_genesis: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct GovernanceQueue {
    pub version: u8,
    pub pending_admin: [u8; 32],
    pub admin_activates_at: i64,
    pub admin_expires_at: i64,
    pub pending_treasury: [u8; 32],
    pub treasury_activates_at: i64,
    pub chain_genesis: [u8; 32],
    pub _reserved: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct Provider {
    pub provider: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub evidence_hash: [u8; 32],
    pub expires_at: i64,
    pub verifier_epoch: u64,
    pub banned: bool,
    pub _reserved: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct Channel {
    pub buyer: [u8; 32],
    pub provider: [u8; 32],
    pub mint: [u8; 32],
    pub channel_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub deposit: u64,
    pub settled: u64,
    pub expires_at: i64,
    pub fee_bps: u16,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct LabelDef {
    pub id: u8,
    pub name: [u8; LABEL_NAME_LEN],
    pub meaning: [u8; LABEL_MEANING_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, BorshDeserialize)]
pub struct Grant {
    pub label: u8,
    pub expires_at: i64,
    pub evidence_hash: [u8; 32],
    pub granted_at: i64,
    pub granted_by: [u8; 32],
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct ProviderInfo {
    pub operator: [u8; 64],
    pub jurisdiction: [u8; 2],
    pub website: [u8; 96],
    pub note: [u8; 160],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct ProviderTrust {
    pub provider: [u8; 32],
    pub grants: [Grant; MAX_GRANTS],
    pub info: ProviderInfo,
    pub info_set_at: i64,
    pub info_set_by: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct ProviderStats {
    pub provider: [u8; 32],
    pub fee_units: u64,
    pub fee_bearing_units: u64,
    pub first_fee_at: i64,
    pub ban_count: u32,
    pub last_ban_at: i64,
    pub _reserved: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct AllowedMint {
    pub mint: [u8; 32],
    pub token_program: [u8; 32],
    pub enabled: bool,
    pub created_at: i64,
    pub _reserved: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, BorshDeserialize)]
pub struct ProviderPayout {
    pub provider: [u8; 32],
    pub payout_owner: [u8; 32],
    pub updated_at: i64,
    pub _reserved: [u8; 16],
}

pub fn check_admission(
    config: &Config,
    record: &Provider,
    manifest: &RouteManifest,
    now_secs: i64,
) -> Result<(), ProtocolError> {
    let provider_bytes = parse_solana_address(&manifest.provider)?;
    let mhash = hash_manifest(manifest)?;
    if config.paused
        || config.verifier_epoch == 0
        || record.banned
        || record.provider != provider_bytes
        || record.verifier_epoch != config.verifier_epoch
        || record.expires_at <= now_secs
        || record.manifest_hash != mhash
        || record.evidence_hash == [0u8; 32]
    {
        return Err(ProtocolError::Invalid(
            "Provider is unavailable or the admitted manifest differs".into(),
        ));
    }
    if matches!(manifest.privacy, PrivacyPolicy::Zde(_)) {
        let admission_hash = zde_admission_hash(manifest)?;
        if record.evidence_hash != admission_hash {
            return Err(ProtocolError::Invalid(
                "Provider requires a current ZDE policy admission".into(),
            ));
        }
    } else if matches!(manifest.privacy, PrivacyPolicy::AttestedProximus(_)) {
        let admission_hash = proximus_admission_hash(manifest)?;
        if record.evidence_hash != admission_hash {
            return Err(ProtocolError::Invalid(
                "Provider requires a current Proximus TEE admission".into(),
            ));
        }
    }
    Ok(())
}

pub fn check_channel(
    config: &Config,
    record: &Provider,
    channel: &Channel,
    manifest: &RouteManifest,
    now_secs: i64,
) -> Result<(), ProtocolError> {
    check_admission(config, record, manifest, now_secs)?;
    let provider_bytes = parse_solana_address(&manifest.provider)?;
    let mhash = hash_manifest(manifest)?;
    if channel.provider != provider_bytes
        || channel.mint != config.mint
        || channel.deposit == 0
        || channel.manifest_hash != mhash
        || channel.expires_at <= now_secs.saturating_add(REDEMPTION_BUFFER_SECS)
    {
        return Err(ProtocolError::Invalid(
            "Channel terms differ or the channel is too close to expiry".into(),
        ));
    }
    Ok(())
}

pub fn parse_label_name(text: &str) -> Result<&str, ProtocolError> {
    if !(2..=16).contains(&text.len())
        || !text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(ProtocolError::Invalid(format!(
            "Invalid label name {text:?}: use 2 to 16 characters from a-z and 0-9"
        )));
    }
    Ok(text)
}

pub fn parse_label_policy(text: &str) -> Result<Vec<String>, ProtocolError> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for part in text.split(',') {
        let name = parse_label_name(part)?;
        if !seen.insert(name) {
            return Err(ProtocolError::Invalid(
                "Label requirement names a label twice".into(),
            ));
        }
        names.push(name.to_string());
    }
    Ok(names)
}

pub fn printable(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b == 0 {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelGrantView {
    pub name: String,
    pub id: u8,
    pub expires_at: i64,
    pub current: bool,
    pub lapsed: bool,
    pub voided: bool,
    pub evidence_hash: String,
    pub granted_at: i64,
    pub granted_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustView {
    pub labels: Vec<LabelGrantView>,
    pub curator_appointed: bool,
}

pub fn read_trust(
    config: &Config,
    vocabulary: &[(u8, String)],
    trust: Option<&ProviderTrust>,
    now_secs: i64,
) -> TrustView {
    let curator_appointed = config.curator != SYSTEM_PROGRAM_ID;
    let Some(trust) = trust else {
        return TrustView {
            labels: Vec::new(),
            curator_appointed,
        };
    };
    let names: HashMap<u8, &str> = vocabulary
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let labels = trust
        .grants
        .iter()
        .filter(|g| g.expires_at != 0)
        .map(|grant| {
            let voided = grant.epoch != config.curator_epoch;
            let lapsed = now_secs >= grant.expires_at;
            let name = names
                .get(&grant.label)
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| format!("unknown-{}", grant.label));
            LabelGrantView {
                name,
                id: grant.label,
                expires_at: grant.expires_at,
                current: curator_appointed && !voided && !lapsed,
                lapsed,
                voided,
                evidence_hash: hex::encode(grant.evidence_hash),
                granted_at: grant.granted_at,
                granted_by: bs58::encode(grant.granted_by).into_string(),
            }
        })
        .collect();
    TrustView {
        labels,
        curator_appointed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmetLabel {
    pub label: String,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelCheckVerdict {
    Ok,
    Unmet(Vec<UnmetLabel>),
}

pub fn check_labels(
    labels: &[LabelGrantView],
    required: &[String],
    now_secs: i64,
) -> LabelCheckVerdict {
    let mut unmet = Vec::new();
    for label in required {
        let grants: Vec<&LabelGrantView> = labels.iter().filter(|g| &g.name == label).collect();
        let reasons: Vec<Option<&'static str>> = grants
            .iter()
            .map(|grant| {
                if grant.voided {
                    Some("voided")
                } else if now_secs >= grant.expires_at {
                    Some("lapsed")
                } else if grant.current {
                    None
                } else {
                    Some("no-curator")
                }
            })
            .collect();
        if !grants.is_empty() && reasons.iter().any(Option::is_none) {
            continue;
        }
        let reason = reasons
            .iter()
            .flatten()
            .copied()
            .find(|r| *r != "voided")
            .or_else(|| reasons.first().and_then(|r| *r))
            .unwrap_or("not-granted");
        unmet.push(UnmetLabel {
            label: label.clone(),
            reason,
        });
    }
    if unmet.is_empty() {
        LabelCheckVerdict::Ok
    } else {
        LabelCheckVerdict::Unmet(unmet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pda_derivation_is_deterministic_and_off_curve() {
        let program = parse_solana_address("3yW3PMGuDvKYHDCq4PTttbmh8uqn8UihCCUaMR1zhLua").unwrap();
        let (pda, _bump) = find_program_address(&[b"config"], &program);
        assert!(VerifyingKey::from_bytes(&pda).is_err());
        assert_eq!(config_pda(&program), pda);
    }

    #[test]
    fn label_policy_and_verdict_precedence() {
        assert_eq!(
            parse_label_policy("soc2,iso27001").unwrap(),
            vec!["soc2".to_string(), "iso27001".to_string()]
        );
        assert!(parse_label_policy("soc2,soc2").is_err());
        assert!(parse_label_policy("BadLabel").is_err());

        let labels = vec![LabelGrantView {
            name: "soc2".into(),
            id: 0,
            expires_at: 1,
            current: false,
            lapsed: true,
            voided: false,
            evidence_hash: String::new(),
            granted_at: 0,
            granted_by: String::new(),
        }];
        let verdict = check_labels(&labels, &["soc2".into(), "iso27001".into()], 1_000_000);
        assert_eq!(
            verdict,
            LabelCheckVerdict::Unmet(vec![
                UnmetLabel {
                    label: "soc2".into(),
                    reason: "lapsed"
                },
                UnmetLabel {
                    label: "iso27001".into(),
                    reason: "not-granted"
                },
            ])
        );
    }
}
