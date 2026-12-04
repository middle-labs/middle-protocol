use anchor_lang::prelude::*;

use crate::rules::is_free_slot;

pub const CONFIG_VERSION: u8 = 1;
pub const MAX_LABELS: usize = 16;
pub const MAX_GRANTS: usize = 8;
pub const LABEL_NAME_LEN: usize = 16;
pub const LABEL_MEANING_LEN: usize = 64;

#[account(borsh)]
#[derive(InitSpace)]
pub struct Config {
    pub version: u8,
    pub admin: Address,
    pub guardian: Address,
    pub verifier: Address,
    pub treasury: Address,
    pub mint: Address,
    pub verifier_epoch: u64,
    pub fee_bps: u16,
    pub pending_fee_bps: u16,
    pub fee_activates_at: i64,
    pub paused: bool,
    pub curator: Address,
    pub curator_epoch: u64,
    pub label_count: u8,
    /// Per-channel deposit cap in USDC base units (0 = uncapped).
    pub max_channel_deposit: u64,
    /// Rolling window inflow ceiling in USDC base units (0 = uncapped).
    pub window_inflow_cap: u64,
    /// Duration of the rolling inflow window in seconds (0 = uncapped).
    pub window_duration_secs: i64,
    /// Start unix timestamp of the current inflow accounting window.
    pub window_started_at: i64,
    /// Total USDC base units deposited during the current window.
    pub window_inflow_used: u64,
    /// Irreversible flag flipped on by `init_pq_guard` requiring on-chain WOTS+/XMSS
    /// post-quantum approval for privileged governance actions (consumes byte 0 of former `_reserved`).
    pub pq_guard_enabled: bool,
    /// Zero-initialized space reserved for backwards-compatible future upgrades.
    pub _reserved: [u8; 15],
}

impl Config {
    pub(crate) fn fee_at(&self, now: i64) -> u16 {
        crate::rules::fee_at(
            now,
            self.fee_bps,
            self.pending_fee_bps,
            self.fee_activates_at,
        )
    }
}

/// Companion PDA (`seeds = [b"pq_guard"]`) enforcing RFC 8391 256-bit SHA-256 WOTS+ / XMSS
/// Merkle-tree post-quantum governance approvals alongside Squads v4 multisig CPI.
#[account(borsh)]
#[derive(InitSpace)]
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
    /// Immutable cluster genesis hash snapshotted from `GovernanceQueue.chain_genesis`.
    pub chain_genesis: [u8; 32],
}

/// Companion PDA (`seeds = [b"governance"]`) holding timelocked governance proposals
/// and the immutable cluster genesis hash so hot-path and trust contexts stay well
/// within the 4 KB SBF stack frame.
#[account(borsh)]
#[derive(InitSpace)]
pub struct GovernanceQueue {
    pub version: u8,
    /// The off-curve address `propose_admin` named, promoted by `accept_admin` after 48h timelock.
    pub pending_admin: Address,
    /// Earliest unix timestamp `accept_admin` may execute (0 when none is pending).
    pub admin_activates_at: i64,
    /// Latest unix timestamp `accept_admin` may execute (0 when none is pending).
    pub admin_expires_at: i64,
    /// The treasury address `propose_treasury` named (zero when none is pending).
    pub pending_treasury: Address,
    /// Earliest unix timestamp `apply_treasury` may execute (0 when none is pending).
    pub treasury_activates_at: i64,
    /// Immutable cluster genesis hash (decoded from `rpc.getGenesisHash()`), consuming the
    /// first 32 bytes of former `_reserved`. Once non-zero, it can never change.
    pub chain_genesis: [u8; 32],
    /// Zero-initialized space reserved for future governance proposals.
    pub _reserved: [u8; 32],
}

#[account(borsh)]
#[derive(InitSpace)]
pub struct Provider {
    pub provider: Address,
    pub manifest_hash: [u8; 32],
    pub evidence_hash: [u8; 32],
    pub expires_at: i64,
    pub verifier_epoch: u64,
    pub banned: bool,
    pub _reserved: [u8; 16],
}

impl Provider {
    pub(crate) fn revoke_attestation(&mut self) {
        self.evidence_hash = [0; 32];
        self.expires_at = 0;
        self.verifier_epoch = 0;
    }
}

#[account(borsh)]
#[derive(InitSpace)]
pub struct BuyerSequence {
    pub next: u64,
}

#[account(borsh)]
#[derive(InitSpace)]
pub struct Channel {
    pub buyer: Address,
    pub provider: Address,
    pub mint: Address,
    pub channel_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub deposit: u64,
    pub settled: u64,
    pub expires_at: i64,
    pub fee_bps: u16,
    pub sequence: u64,
}

/// One account per label. Append-only: nothing changes or closes it, and ids are never reused.
#[account(borsh)]
#[derive(InitSpace)]
pub struct LabelDef {
    pub id: u8,
    pub name: [u8; LABEL_NAME_LEN],
    pub meaning: [u8; LABEL_MEANING_LEN],
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Default, InitSpace, IdlType)]
pub struct Grant {
    pub label: u8,
    pub expires_at: i64,
    pub evidence_hash: [u8; 32],
    pub granted_at: i64,
    pub granted_by: Address,
    pub epoch: u64,
}

impl Grant {
    pub(crate) fn is_free(&self, current_epoch: u64) -> bool {
        is_free_slot(self.expires_at, self.epoch, current_epoch)
    }
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, InitSpace, IdlType)]
pub struct ProviderInfo {
    pub operator: [u8; 64],
    pub jurisdiction: [u8; 2],
    pub website: [u8; 96],
    pub note: [u8; 160],
}

#[account(borsh)]
#[derive(InitSpace)]
pub struct ProviderTrust {
    pub provider: Address,
    pub grants: [Grant; MAX_GRANTS],
    pub info: ProviderInfo,
    pub info_set_at: i64,
    pub info_set_by: Address,
}

impl ProviderTrust {
    /// The slot to write `label` into: the one already holding it, else the first free one.
    pub(crate) fn slot_for_grant(&self, label: u8, current_epoch: u64) -> Option<usize> {
        self.slot_holding(label, current_epoch).or_else(|| {
            self.grants
                .iter()
                .position(|grant| grant.is_free(current_epoch))
        })
    }

    pub(crate) fn slot_holding(&self, label: u8, current_epoch: u64) -> Option<usize> {
        self.grants
            .iter()
            .position(|grant| grant.label == label && !grant.is_free(current_epoch))
    }
}

/// Counted by the program, never written by a role. Every addition saturates.
#[account(borsh)]
#[derive(InitSpace)]
pub struct ProviderStats {
    pub provider: Address,
    pub fee_units: u64,
    pub fee_bearing_units: u64,
    pub first_fee_at: i64,
    pub ban_count: u32,
    pub last_ban_at: i64,
    pub _reserved: [u8; 32],
}

impl ProviderStats {
    /// Cannot fail: `settle` calls it after the money arithmetic has succeeded.
    pub(crate) fn record_settlement(&mut self, fee_bps: u16, delta: u64, fee: u64, now: i64) {
        if fee_bps == 0 {
            return;
        }
        self.fee_bearing_units = self.fee_bearing_units.saturating_add(delta);
        self.fee_units = self.fee_units.saturating_add(fee);
        if self.first_fee_at == 0 && fee > 0 {
            self.first_fee_at = now;
        }
    }

    /// Cannot fail: `set_provider_banned` calls it on a not-banned to banned transition.
    pub(crate) fn record_ban(&mut self, now: i64) {
        self.ban_count = self.ban_count.saturating_add(1);
        self.last_ban_at = now;
    }
}

/// Companion PDA (`seeds = [b"mint", mint.as_ref()]`) allowlisting additional 6-decimal
/// USD-denominated SPL or Token-2022 mints alongside canonical `Config.mint` (USDC).
#[account(borsh)]
#[derive(InitSpace)]
pub struct AllowedMint {
    pub mint: Address,
    pub token_program: Address,
    pub enabled: bool,
    pub created_at: i64,
    pub _reserved: [u8; 16],
}

/// Companion PDA (`seeds = [b"payout", provider.as_ref()]`) separating a provider's
/// settlement payout wallet (e.g. cold vault or upstream rolling-credit deposit address)
/// from its hot operational signing identity (`Provider.provider`).
#[account(borsh)]
#[derive(InitSpace)]
pub struct ProviderPayout {
    pub provider: Address,
    pub payout_owner: Address,
    pub updated_at: i64,
    pub _reserved: [u8; 16],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats() -> ProviderStats {
        ProviderStats {
            provider: Address::default(),
            fee_units: 0,
            fee_bearing_units: 0,
            first_fee_at: 0,
            ban_count: 0,
            last_ban_at: 0,
            _reserved: [0; 32],
        }
    }

    fn trust() -> ProviderTrust {
        ProviderTrust {
            provider: Address::default(),
            grants: [Grant::default(); MAX_GRANTS],
            info: ProviderInfo {
                operator: [0; 64],
                jurisdiction: [0; 2],
                website: [0; 96],
                note: [0; 160],
            },
            info_set_at: 0,
            info_set_by: Address::default(),
        }
    }

    fn granted(label: u8, epoch: u64) -> Grant {
        Grant {
            label,
            expires_at: 1_000,
            epoch,
            ..Grant::default()
        }
    }

    #[test]
    fn settlement_counts_only_fee_bearing_channels() {
        let mut free = stats();
        free.record_settlement(0, 700, 0, 100);
        assert_eq!(
            (free.fee_units, free.fee_bearing_units, free.first_fee_at),
            (0, 0, 0)
        );

        let mut counted = stats();
        counted.record_settlement(250, 399, 9, 100);
        counted.record_settlement(250, 301, 8, 200);
        assert_eq!(counted.fee_units, 17);
        assert_eq!(counted.fee_bearing_units, 700);
        assert_eq!(counted.first_fee_at, 100);
    }

    #[test]
    fn dust_settlement_counts_volume_but_does_not_start_the_fee_clock() {
        let mut dust = stats();
        dust.record_settlement(1, 3, 0, 100);
        assert_eq!(
            (dust.fee_units, dust.fee_bearing_units, dust.first_fee_at),
            (0, 3, 0)
        );
        dust.record_settlement(1, 10_000, 1, 300);
        assert_eq!(dust.first_fee_at, 300);
        dust.record_settlement(1, 10_000, 1, 400);
        assert_eq!(dust.first_fee_at, 300);
    }

    #[test]
    fn settlement_saturates_and_never_lowers_a_counter() {
        let edges = [0, 1, u64::MAX - 1, u64::MAX];
        for fee_units in edges {
            for fee_bearing_units in edges {
                for delta in edges {
                    for fee in edges {
                        for fee_bps in [0, 1, 1_000, u16::MAX] {
                            let mut after = stats();
                            after.fee_units = fee_units;
                            after.fee_bearing_units = fee_bearing_units;
                            after.first_fee_at = 7;
                            after.record_settlement(fee_bps, delta, fee, i64::MAX);
                            assert!(after.fee_units >= fee_units);
                            assert!(after.fee_bearing_units >= fee_bearing_units);
                            assert_eq!(after.first_fee_at, 7);
                        }
                    }
                }
            }
        }
        let mut full = stats();
        full.fee_units = u64::MAX - 1;
        full.fee_bearing_units = u64::MAX - 5;
        full.record_settlement(250, 700, 17, 100);
        assert_eq!(
            (full.fee_units, full.fee_bearing_units),
            (u64::MAX, u64::MAX)
        );
    }

    #[test]
    fn ban_counter_saturates_and_records_the_last_ban() {
        let mut banned = stats();
        banned.record_ban(100);
        banned.record_ban(200);
        assert_eq!((banned.ban_count, banned.last_ban_at), (2, 200));
        banned.ban_count = u32::MAX;
        banned.record_ban(300);
        assert_eq!((banned.ban_count, banned.last_ban_at), (u32::MAX, 300));
    }

    #[test]
    fn grant_slot_is_the_holder_else_the_first_free_one() {
        let mut record = trust();
        assert_eq!(record.slot_for_grant(3, 1), Some(0));
        record.grants[0] = granted(3, 1);
        record.grants[1] = granted(5, 1);
        assert_eq!(record.slot_for_grant(5, 1), Some(1));
        assert_eq!(record.slot_for_grant(9, 1), Some(2));
        assert_eq!(record.slot_holding(9, 1), None);
    }

    #[test]
    fn a_voided_or_cleared_slot_is_free_and_a_full_record_has_none() {
        let mut record = trust();
        for slot in 0..MAX_GRANTS {
            record.grants[slot] = granted(slot as u8, 1);
        }
        assert_eq!(record.slot_for_grant(9, 1), None);
        assert_eq!(record.slot_for_grant(2, 1), Some(2));
        // A grant written under an earlier epoch is free, and does not count as held.
        assert_eq!(record.slot_for_grant(9, 2), Some(0));
        assert_eq!(record.slot_holding(2, 2), None);
        record.grants[4] = Grant::default();
        assert_eq!(record.slot_for_grant(9, 1), Some(4));
    }
}
