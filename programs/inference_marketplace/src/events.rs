use anchor_lang::prelude::*;

use crate::state::{LABEL_MEANING_LEN, LABEL_NAME_LEN};

#[event]
#[derive(InitSpace)]
pub struct ConfigInitialized {
    pub admin: Address,
    pub guardian: Address,
    pub verifier: Address,
    pub treasury: Address,
    pub mint: Address,
    pub fee_bps: u16,
    pub upgrade_authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct PausedChanged {
    pub paused: bool,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct FeeScheduled {
    pub current_fee_bps: u16,
    pub pending_fee_bps: u16,
    pub activates_at: i64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct VerifierChanged {
    pub verifier: Address,
    pub verifier_epoch: u64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ProviderBanChanged {
    pub provider: Address,
    pub banned: bool,
    pub ban_count: u32,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct CircuitBreakerChanged {
    pub max_channel_deposit: u64,
    pub window_inflow_cap: u64,
    pub window_duration_secs: i64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ChannelSettled {
    pub provider: Address,
    pub channel: Address,
    pub cumulative: u64,
    pub units: u64,
    pub fee_units: u64,
}

#[event]
#[derive(InitSpace)]
pub struct CuratorChanged {
    pub curator: Address,
    pub curator_epoch: u64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct LabelDefined {
    pub id: u8,
    pub name: [u8; LABEL_NAME_LEN],
    pub meaning: [u8; LABEL_MEANING_LEN],
}

#[event]
#[derive(InitSpace)]
pub struct LabelGranted {
    pub provider: Address,
    pub label: u8,
    pub expires_at: i64,
    pub evidence_hash: [u8; 32],
    pub curator: Address,
    pub epoch: u64,
}

#[event]
#[derive(InitSpace)]
pub struct LabelCleared {
    pub provider: Address,
    pub label: u8,
    pub curator: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ProviderInfoSet {
    pub provider: Address,
    pub curator: Address,
}

#[event]
#[derive(InitSpace)]
pub struct GuardianChanged {
    pub guardian: Address,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct TreasuryProposed {
    pub pending_treasury: Address,
    pub activates_at: i64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct TreasuryChanged {
    pub treasury: Address,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct AdminProposed {
    pub pending_admin: Address,
    pub activates_at: i64,
    pub expires_at: i64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct AdminChanged {
    pub admin: Address,
    pub previous: Address,
}

#[event]
#[derive(InitSpace)]
pub struct FeesWithdrawn {
    pub treasury: Address,
    pub amount: u64,
}

#[event]
#[derive(InitSpace)]
pub struct PqGuardInitialized {
    pub merkle_root: [u8; 32],
    pub pub_seed: [u8; 32],
    pub tree_height: u8,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct PqActionApproved {
    pub action_hash: [u8; 32],
    pub leaf_index: u16,
    pub epoch: u64,
    pub expires_at: i64,
}

#[event]
#[derive(InitSpace)]
pub struct PqRootRotated {
    pub merkle_root: [u8; 32],
    pub pub_seed: [u8; 32],
    pub tree_height: u8,
    pub epoch: u64,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ChainGenesisSet {
    pub chain_genesis: [u8; 32],
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct MintRegistered {
    pub mint: Address,
    pub token_program: Address,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct MintEnabledChanged {
    pub mint: Address,
    pub enabled: bool,
    pub authority: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ProviderPayoutSet {
    pub provider: Address,
    pub payout_owner: Address,
}

#[event]
#[derive(InitSpace)]
pub struct ChannelToppedUp {
    pub buyer: Address,
    pub provider: Address,
    pub channel: Address,
    pub additional_deposit: u64,
    pub new_deposit: u64,
    pub new_expires_at: i64,
}

#[event]
#[derive(InitSpace)]
pub struct ChannelClosed {
    pub buyer: Address,
    pub provider: Address,
    pub channel: Address,
    pub settled: u64,
    pub refunded: u64,
}
