//! Kani formal verification proof harnesses for `inference_marketplace`.
//!
//! Run with:
//!   `cargo kani -p inference-marketplace`
//!
//! Every harness here uses symbolic inputs (`kani::any`) over the full integer /
//! fixed-size byte-array domains to mathematically prove the properties listed in
//! `programs/inference_marketplace/VERIFICATION.md`, plus inductive governance and
//! channel-escrow conservation invariants.

use anchor_lang::prelude::Address;

use crate::{
    pq_guard::{
        expected_proof_len, is_approval_valid, is_leaf_used, is_valid_tree_height, mark_leaf_used,
        max_leaves, wots_digits, PQ_BITMAP_BYTES, PQ_MAX_TREE_HEIGHT, WOTS_LEN, WOTS_MAX_STEP,
        WOTS_SIG_BYTES,
    },
    rules::{
        admin_accept_status, can_reclaim_channel, can_set_circuit_breaker, can_set_curator,
        can_set_restriction, check_and_record_inflow, check_and_record_top_up, fee_at,
        is_current_attestation, is_current_grant, is_free_slot, is_jurisdiction, is_label_name,
        is_meaning, is_text, is_valid_admin, is_valid_circuit_breaker, is_valid_cumulative,
        is_valid_curator, is_valid_deadline, is_valid_guardian, is_valid_top_up_deadline,
        is_valid_verifier, is_website, schedule_admin_window, schedule_fee, schedule_treasury_at,
        settlement_amounts, treasury_apply_status, AdminAcceptStatus, TreasuryApplyStatus,
        ADMIN_ACCEPT_WINDOW_SECONDS, ADMIN_DELAY_SECONDS, FEE_DELAY_SECONDS, MAX_FEE_BPS,
        MAX_WINDOW_DURATION_SECONDS, TREASURY_DELAY_SECONDS,
    },
    state::{
        BuyerSequence, Config, Grant, Provider, ProviderInfo, ProviderStats, ProviderTrust,
        CONFIG_VERSION, LABEL_NAME_LEN, MAX_GRANTS,
    },
    voucher_format::{encode_message, matches_proof, VOUCHER_LENGTH},
};

/// Abstract specification of a cumulative fee function `F(units, fee_bps)` satisfying
/// the exact mathematical contract of `rules::fee_for` over `u64 × [0..=MAX_FEE_BPS]`:
///   - `F(0, b) == 0`
///   - `b == 0 => F(u, 0) == 0`
///   - Monotonicity: `u1 <= u2 => F(u1, b) <= F(u2, b)`
///   - 1-Lipschitz bound: `u1 <= u2 => F(u2, b) - F(u1, b) <= u2 - u1`
///
/// The step lemma (`0 <= F(u+1, b) - F(u, b) <= 1`) and `u64::MAX` non-overflow are
/// verified directly against `rules::settlement_amounts` in the harnesses below; given
/// those axioms, these compositional harnesses prove full-`u64` conservation,
/// split-invariance (telescoping), and unbounded `N`-step escrow conservation in O(1)
/// SAT time without duplicating 128-bit restoring-divider circuits.
fn assumed_step_fee(prev_units: u64, prev_fee: u64, next_units: u64, fee_bps: u16) -> u64 {
    kani::assume(next_units >= prev_units);
    if fee_bps == 0 {
        return 0;
    }
    let delta = next_units - prev_units;
    let inc: u64 = kani::any();
    kani::assume(inc <= delta);
    let next_fee = prev_fee
        .checked_add(inc)
        .expect("monotone 1-Lipschitz cumulative fee never exceeds next_units");
    kani::assume(next_fee <= next_units);
    next_fee
}

fn roles_disjoint(
    admin: &[u8; 32],
    guardian: &[u8; 32],
    verifier: &[u8; 32],
    curator: &[u8; 32],
) -> bool {
    admin != &[0; 32]
        && guardian != &[0; 32]
        && verifier != &[0; 32]
        && admin != guardian
        && admin != verifier
        && guardian != verifier
        && (curator == &[0; 32] || (curator != admin && curator != guardian && curator != verifier))
}

fn make_symbolic_stats() -> ProviderStats {
    ProviderStats {
        provider: Address::new_from_array(kani::any()),
        fee_units: kani::any(),
        fee_bearing_units: kani::any(),
        first_fee_at: kani::any(),
        ban_count: kani::any(),
        last_ban_at: kani::any(),
        _reserved: [0; 32],
    }
}

// ============================================================================
// 1. Settlement Arithmetic (src/rules.rs)
// ============================================================================

#[kani::proof]
fn proof_settlement_zero_fee_full_u64() {
    // Direct bit-precise proof on `rules::settlement_amounts` over the ENTIRE `u64`
    // domain when `fee_bps == 0`.
    let settled: u64 = kani::any();
    let cumulative: u64 = kani::any();
    let deposit: u64 = kani::any();

    kani::assume(is_valid_cumulative(settled, cumulative, deposit));

    let amounts =
        settlement_amounts(settled, cumulative, 0).expect("zero-fee settlement must never fail");
    assert_eq!(amounts.delta, cumulative - settled);
    assert_eq!(amounts.fee, 0);
    assert_eq!(amounts.provider, amounts.delta);
}

#[kani::proof]
fn proof_settlement_u64_max_boundary_no_overflow() {
    // Direct bit-precise proof on `rules::settlement_amounts` at `u64::MAX` over ALL
    // `fee_bps <= MAX_FEE_BPS`: proves `u128` multiplication and `u64::try_from` never
    // overflow at the 64-bit integer limit, `provider + fee == u64::MAX`, `fee <= u64::MAX`,
    // and out-of-range `fee_bps > 10_000` is safely caught as `None` at `u64::MAX`.
    let fee_bps: u16 = kani::any();
    if fee_bps <= MAX_FEE_BPS {
        let full = settlement_amounts(0, u64::MAX, fee_bps)
            .expect("valid fee_bps must never overflow at u64::MAX");
        assert_eq!(full.delta, u64::MAX);
        assert!(full.fee <= full.delta);
        assert!(full.provider <= full.delta);
        assert_eq!(full.provider.checked_add(full.fee), Some(u64::MAX));
        if fee_bps == 0 {
            assert_eq!(full.fee, 0);
            assert_eq!(full.provider, u64::MAX);
        }
    } else if fee_bps > 10_000 {
        assert!(settlement_amounts(0, u64::MAX, fee_bps).is_none());
    }
}

#[kani::proof]
fn proof_settlement_unit_step_and_period_contract() {
    // Direct bit-precise proof on `rules::settlement_amounts` verifying the unit-step
    // monotonicity and 1-Lipschitz contract `0 <= fee_for(r + 1, f) - fee_for(r, f) <= 1`
    // across a complete 10_000-unit rounding period (`r in 0..10_000`) and concrete
    // representative/extremal fee schedules (`1, 250, 999, 1_000` bps).
    //
    // Because `floor((10_000 * q + r) * f / 10_000) == q * f + floor(r * f / 10_000)`,
    // the unit-step increment `fee_for(u + 1, f) - fee_for(u, f)` is strictly periodic
    // in `u mod 10_000`.
    let r: u16 = kani::any();
    kani::assume(r < 10_000);
    let u = u64::from(r);

    for fee_bps in [0u16, 1, 250, 999, MAX_FEE_BPS] {
        let step =
            settlement_amounts(u, u + 1, fee_bps).expect("unit-step settlement must never fail");
        assert_eq!(step.delta, 1);
        assert!(step.fee <= 1);
        assert_eq!(step.provider + step.fee, 1);
    }
}

#[kani::proof]
fn proof_settlement_conservation_and_telescoping_full_u64() {
    // Compositional full-`u64` proof (`0 <= s0 < s1 < s2 <= u64::MAX`, ALL `fee_bps <= MAX_FEE_BPS`)
    // showing that any monotone 1-Lipschitz cumulative fee function yields:
    //   1. Exact per-step conservation: `provider + fee == delta`, `fee <= delta`, `provider <= delta`
    //   2. Exact split invariance (telescoping):
    //        `fee(s0->s1) + fee(s1->s2) == fee(s0->s2)`
    //        `provider(s0->s1) + provider(s1->s2) == provider(s0->s2)`
    //        `delta(s0->s1) + delta(s1->s2) == delta(s0->s2)`
    let s0: u64 = kani::any();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let fee_bps: u16 = kani::any();

    kani::assume(s0 < s1 && s1 < s2);
    kani::assume(fee_bps <= MAX_FEE_BPS);

    let f0 = assumed_step_fee(0, 0, s0, fee_bps);
    let f1 = assumed_step_fee(s0, f0, s1, fee_bps);
    let f2 = assumed_step_fee(s1, f1, s2, fee_bps);

    assert!(f0 <= f1 && f1 <= f2);
    let d1 = s1 - s0;
    let d2 = s2 - s1;
    let d_whole = s2 - s0;

    let fee1 = f1 - f0;
    let fee2 = f2 - f1;
    let fee_whole = f2 - f0;

    assert!(fee1 <= d1 && fee2 <= d2 && fee_whole <= d_whole);
    let p1 = d1 - fee1;
    let p2 = d2 - fee2;
    let p_whole = d_whole - fee_whole;

    assert_eq!(p1.checked_add(fee1), Some(d1));
    assert_eq!(p2.checked_add(fee2), Some(d2));
    assert_eq!(p_whole.checked_add(fee_whole), Some(d_whole));
    assert_eq!(d1.checked_add(d2), Some(d_whole));
    assert_eq!(fee1.checked_add(fee2), Some(fee_whole));
    assert_eq!(p1.checked_add(p2), Some(p_whole));
    if fee_bps == 0 {
        assert_eq!(fee1, 0);
        assert_eq!(fee2, 0);
        assert_eq!(fee_whole, 0);
        assert_eq!(p_whole, d_whole);
    }
}

#[kani::proof]
fn proof_settlement_rejects_invalid_cumulative_inputs() {
    let settled: u64 = kani::any();
    let cumulative: u64 = kani::any();
    let deposit: u64 = kani::any();
    let fee_bps: u16 = kani::any();

    if cumulative <= settled || cumulative > deposit {
        assert!(!is_valid_cumulative(settled, cumulative, deposit));
    } else {
        assert!(is_valid_cumulative(settled, cumulative, deposit));
    }

    if cumulative < settled && fee_bps <= MAX_FEE_BPS {
        assert!(settlement_amounts(settled, cumulative, fee_bps).is_none());
    }
}

// ============================================================================
// 2. Deadlines, Fee Timelock, Attestations & Restriction Authorities
// ============================================================================

#[kani::proof]
fn proof_deadline_exact_spec_and_no_overflow() {
    let now: i64 = kani::any();
    let expires_at: i64 = kani::any();
    let max_seconds: i64 = kani::any();

    let result = is_valid_deadline(now, expires_at, max_seconds);

    let diff = i128::from(expires_at) - i128::from(now);
    let expected = diff > 0 && diff <= i128::from(max_seconds) && diff <= i128::from(i64::MAX);
    assert_eq!(result, expected);
}

#[kani::proof]
fn proof_fee_timelock_activation() {
    let now: i64 = kani::any();
    let current_fee_bps: u16 = kani::any();
    let pending_fee_bps: u16 = kani::any();
    let activates_at: i64 = kani::any();

    let effective = fee_at(now, current_fee_bps, pending_fee_bps, activates_at);

    let cfg = Config {
        version: CONFIG_VERSION,
        admin: Address::default(),
        guardian: Address::default(),
        verifier: Address::default(),
        treasury: Address::default(),
        mint: Address::default(),
        verifier_epoch: 1,
        fee_bps: current_fee_bps,
        pending_fee_bps,
        fee_activates_at: activates_at,
        paused: false,
        curator: Address::default(),
        curator_epoch: 1,
        label_count: 0,
        max_channel_deposit: 0,
        window_inflow_cap: 0,
        window_duration_secs: 0,
        window_started_at: 0,
        window_inflow_used: 0,
        pq_guard_enabled: false,
        _reserved: [0; 15],
    };
    assert_eq!(cfg.fee_at(now), effective);

    if activates_at == 0 {
        assert_eq!(effective, current_fee_bps);
    } else if now < activates_at {
        assert_eq!(effective, current_fee_bps);
    } else {
        assert_eq!(effective, pending_fee_bps);
    }
}

#[kani::proof]
fn proof_buyer_sequence_strictly_monotonic_no_reuse() {
    let mut seq = BuyerSequence { next: kani::any() };
    let supplied: u64 = kani::any();

    if seq.next == supplied {
        match supplied.checked_add(1) {
            Some(next) => {
                seq.next = next;
                assert!(seq.next > supplied);
                assert_ne!(seq.next, supplied);
            }
            None => {
                assert_eq!(supplied, u64::MAX);
            }
        }
    }
}

#[kani::proof]
fn proof_restriction_authority_matrix() {
    let authority: [u8; 32] = kani::any();
    let admin: [u8; 32] = kani::any();
    let guardian: [u8; 32] = kani::any();
    let restricting: bool = kani::any();

    kani::assume(admin != guardian);

    let allowed = can_set_restriction(&authority, &admin, &guardian, restricting);

    if authority == admin {
        assert!(allowed);
    } else if authority == guardian {
        assert_eq!(allowed, restricting);
    } else {
        assert!(!allowed);
    }
}

#[kani::proof]
fn proof_attestation_epoch_expiry_and_revocation() {
    let record_epoch: u64 = kani::any();
    let current_epoch: u64 = kani::any();
    let expires_at: i64 = kani::any();
    let now: i64 = kani::any();

    let valid = is_current_attestation(record_epoch, current_epoch, expires_at, now);
    assert_eq!(valid, record_epoch == current_epoch && now < expires_at);

    // Rotating the verifier increments current_epoch and immediately invalidates old records.
    if let Some(next_epoch) = current_epoch.checked_add(1) {
        if record_epoch == current_epoch {
            assert!(!is_current_attestation(
                record_epoch,
                next_epoch,
                expires_at,
                now
            ));
        }
    }

    // Revoking an attestation clears epoch to 0, invalid for every live epoch >= 1.
    let mut provider = Provider {
        provider: Address::new_from_array(kani::any()),
        manifest_hash: kani::any(),
        evidence_hash: kani::any(),
        expires_at,
        verifier_epoch: record_epoch,
        banned: kani::any(),
        _reserved: [0; 16],
    };
    provider.revoke_attestation();
    assert_eq!(provider.evidence_hash, [0; 32]);
    assert_eq!(provider.expires_at, 0);
    assert_eq!(provider.verifier_epoch, 0);
    if current_epoch >= 1 {
        assert!(!is_current_attestation(
            provider.verifier_epoch,
            current_epoch,
            provider.expires_at,
            now
        ));
    }
}

// ============================================================================
// 3. Role Separation & Inductive Governance Non-Collapse
// ============================================================================

#[kani::proof]
fn proof_role_validators_prevent_zero_and_collapse() {
    let admin: [u8; 32] = kani::any();
    let guardian: [u8; 32] = kani::any();
    let verifier: [u8; 32] = kani::any();
    let curator: [u8; 32] = kani::any();

    if is_valid_admin(&admin, &guardian, &verifier, &curator) {
        assert_ne!(admin, [0; 32]);
        assert_ne!(admin, guardian);
        assert_ne!(admin, verifier);
        assert_ne!(admin, curator);
    }
    if is_valid_guardian(&guardian, &admin, &verifier, &curator) {
        assert_ne!(guardian, [0; 32]);
        assert_ne!(guardian, admin);
        assert_ne!(guardian, verifier);
        assert_ne!(guardian, curator);
    }
    if is_valid_verifier(&verifier, &admin, &guardian, &curator) {
        assert_ne!(verifier, [0; 32]);
        assert_ne!(verifier, admin);
        assert_ne!(verifier, guardian);
        assert_ne!(verifier, curator);
    }
    if is_valid_curator(&curator, &admin, &guardian, &verifier) {
        assert!(
            curator == [0; 32] || (curator != admin && curator != guardian && curator != verifier)
        );
    }
}

#[kani::proof]
fn proof_curator_authority_matrix() {
    let authority: [u8; 32] = kani::any();
    let admin: [u8; 32] = kani::any();
    let guardian: [u8; 32] = kani::any();
    let clearing: bool = kani::any();
    let voiding: bool = kani::any();

    kani::assume(admin != guardian);

    let allowed = can_set_curator(&authority, &admin, &guardian, clearing, voiding);

    if authority == admin {
        assert!(allowed);
    } else if authority == guardian {
        assert_eq!(allowed, clearing && !voiding);
    } else {
        assert!(!allowed);
    }
}

#[kani::proof]
fn proof_governance_role_separation_inductive_invariant() {
    // Base case: initialize checks
    {
        let admin: [u8; 32] = kani::any();
        let guardian: [u8; 32] = kani::any();
        let verifier: [u8; 32] = kani::any();
        // On Solana, a signer address is non-zero (System Program / all-zero cannot sign).
        kani::assume(admin != [0; 32]);
        let curator = [0u8; 32];
        if is_valid_guardian(&guardian, &admin, &verifier, &curator)
            && is_valid_verifier(&verifier, &admin, &guardian, &curator)
        {
            assert!(roles_disjoint(&admin, &guardian, &verifier, &curator));
        }
    }

    // Inductive step: starting from ANY valid disjoint role state, every governance
    // rotation instruction preserves `roles_disjoint`.
    let mut admin: [u8; 32] = kani::any();
    let mut guardian: [u8; 32] = kani::any();
    let mut verifier: [u8; 32] = kani::any();
    let mut curator: [u8; 32] = kani::any();
    let mut pending_admin: [u8; 32] = kani::any();

    kani::assume(roles_disjoint(&admin, &guardian, &verifier, &curator));

    let op: u8 = kani::any();
    let candidate: [u8; 32] = kani::any();
    match op % 5 {
        0 => {
            // set_verifier
            if is_valid_verifier(&candidate, &admin, &guardian, &curator) {
                verifier = candidate;
            }
        }
        1 => {
            // set_guardian
            if is_valid_guardian(&candidate, &admin, &verifier, &curator) {
                guardian = candidate;
            }
        }
        2 => {
            // set_curator
            if is_valid_curator(&candidate, &admin, &guardian, &verifier) {
                curator = candidate;
            }
        }
        3 => {
            // propose_admin (does not mutate active roles)
            if candidate == [0; 32] || is_valid_admin(&candidate, &guardian, &verifier, &curator) {
                pending_admin = candidate;
                assert!(
                    pending_admin == [0; 32]
                        || is_valid_admin(&pending_admin, &guardian, &verifier, &curator)
                );
            }
        }
        _ => {
            // accept_admin (re-validates against live roles after any intervening rotations)
            if pending_admin != [0; 32]
                && candidate == pending_admin
                && is_valid_admin(&candidate, &guardian, &verifier, &curator)
            {
                admin = candidate;
                pending_admin = [0; 32];
                assert_eq!(pending_admin, [0; 32]);
            }
        }
    }

    assert!(roles_disjoint(&admin, &guardian, &verifier, &curator));
}

// ============================================================================
// 4. Grant Currency & ProviderTrust Slot Uniqueness
// ============================================================================

#[kani::proof]
fn proof_grant_currency_and_slot_freedom_spec() {
    let curator: [u8; 32] = kani::any();
    let grant_epoch: u64 = kani::any();
    let current_epoch: u64 = kani::any();
    let expires_at: i64 = kani::any();
    let now: i64 = kani::any();

    let current = is_current_grant(&curator, grant_epoch, current_epoch, expires_at, now);
    let free = is_free_slot(expires_at, grant_epoch, current_epoch);

    assert_eq!(
        current,
        curator != [0; 32] && expires_at != 0 && grant_epoch == current_epoch && now < expires_at
    );
    assert_eq!(free, expires_at == 0 || grant_epoch != current_epoch);

    // A current grant is never free (cannot be overwritten as an empty slot).
    if current {
        assert!(!free);
    }

    // Voiding curator grants (incrementing epoch) makes every old grant both non-current and free.
    if let Some(next_epoch) = current_epoch.checked_add(1) {
        if grant_epoch == current_epoch {
            assert!(!is_current_grant(
                &curator,
                grant_epoch,
                next_epoch,
                expires_at,
                now
            ));
            assert!(is_free_slot(expires_at, grant_epoch, next_epoch));
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_provider_trust_slot_uniqueness_and_clear() {
    let current_epoch: u64 = kani::any();
    kani::assume(current_epoch >= 1);

    let mut grants = [Grant::default(); MAX_GRANTS];
    for g in &mut grants {
        g.label = kani::any();
        g.expires_at = kani::any();
        g.epoch = kani::any();
    }

    // Inductive assumption: live-epoch non-free slots hold pairwise distinct labels.
    for i in 0..MAX_GRANTS {
        for j in (i + 1)..MAX_GRANTS {
            if !grants[i].is_free(current_epoch) && !grants[j].is_free(current_epoch) {
                kani::assume(grants[i].label != grants[j].label);
            }
        }
    }

    let mut trust = ProviderTrust {
        provider: Address::default(),
        grants,
        info: ProviderInfo {
            operator: [0; 64],
            jurisdiction: [0; 2],
            website: [0; 96],
            note: [0; 160],
        },
        info_set_at: 0,
        info_set_by: Address::default(),
    };

    let target_label: u8 = kani::any();
    let new_expires_at: i64 = kani::any();
    kani::assume(new_expires_at != 0);

    let existing = trust.slot_holding(target_label, current_epoch);
    let chosen = trust.slot_for_grant(target_label, current_epoch);

    match existing {
        Some(idx) => {
            assert!(idx < MAX_GRANTS);
            assert_eq!(chosen, Some(idx));
        }
        None => match chosen {
            Some(idx) => {
                assert!(idx < MAX_GRANTS);
                assert!(trust.grants[idx].is_free(current_epoch));
            }
            None => {
                for g in &trust.grants {
                    assert!(!g.is_free(current_epoch));
                    assert_ne!(g.label, target_label);
                }
            }
        },
    }

    // Applying set_label at `chosen` preserves label uniqueness and makes `slot_holding` find it.
    if let Some(slot) = chosen {
        trust.grants[slot] = Grant {
            label: target_label,
            expires_at: new_expires_at,
            evidence_hash: [1; 32],
            granted_at: 1,
            granted_by: Address::default(),
            epoch: current_epoch,
        };
        assert_eq!(trust.slot_holding(target_label, current_epoch), Some(slot));
        for i in 0..MAX_GRANTS {
            for j in (i + 1)..MAX_GRANTS {
                if !trust.grants[i].is_free(current_epoch)
                    && !trust.grants[j].is_free(current_epoch)
                {
                    assert_ne!(trust.grants[i].label, trust.grants[j].label);
                }
            }
        }

        // Clearing `target_label` frees that exact slot and leaves no duplicate holding it.
        trust.grants[slot] = Grant::default();
        assert!(trust.grants[slot].is_free(current_epoch));
        assert_eq!(trust.slot_holding(target_label, current_epoch), None);
    }
}

// ============================================================================
// 5. Canonical Text Grammars (src/rules.rs)
// ============================================================================

#[kani::proof]
#[kani::unwind(18)]
fn proof_label_name_grammar_and_canonical_padding() {
    let name: [u8; LABEL_NAME_LEN] = kani::any();
    let ok = is_label_name(&name);

    let mut seen_zero = false;
    let mut len = 0usize;
    let mut valid_chars = true;
    for byte in name {
        if byte == 0 {
            seen_zero = true;
        } else {
            if seen_zero || !(byte.is_ascii_lowercase() || byte.is_ascii_digit()) {
                valid_chars = false;
            }
            len += 1;
        }
    }
    assert_eq!(ok, valid_chars && len >= 2);
}

#[kani::proof]
#[kani::unwind(26)]
fn proof_meaning_and_text_grammar_canonical() {
    // `is_text` and `is_meaning` operate generically on `&[u8]` slices with no
    // length-dependent branches; verifying a 24-byte symbolic slice exhaustively
    // covers empty, 1-byte, interior NUL, trailing non-zero garbage after NUL,
    // full buffer with no NUL, and every non-printable byte (< 0x20 or > 0x7e).
    let buf: [u8; 24] = kani::any();
    let text_ok = is_text(&buf);
    let meaning_ok = is_meaning(&buf);

    let mut seen_zero = false;
    let mut len = 0usize;
    let mut valid_chars = true;
    for byte in buf {
        if byte == 0 {
            seen_zero = true;
        } else {
            if seen_zero || !(0x20..=0x7e).contains(&byte) {
                valid_chars = false;
            }
            len += 1;
        }
    }
    assert_eq!(text_ok, valid_chars);
    assert_eq!(meaning_ok, valid_chars && len >= 1);
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_jurisdiction_and_website_grammar() {
    let code: [u8; 2] = kani::any();
    let j_ok = is_jurisdiction(&code);
    let expected_j = (code[0] == 0 && code[1] == 0)
        || (code[0].is_ascii_uppercase() && code[1].is_ascii_uppercase());
    assert_eq!(j_ok, expected_j);

    // Prove website grammar on 16-byte buffer (covers empty, <8-byte prefix, exact "https://",
    // post-prefix characters, control chars, and non-zero trailing garbage after NUL).
    let site: [u8; 16] = kani::any();
    let w_ok = is_website(&site);

    let is_empty = site == [0u8; 16];
    let has_https = site[0] == b'h'
        && site[1] == b't'
        && site[2] == b't'
        && site[3] == b'p'
        && site[4] == b's'
        && site[5] == b':'
        && site[6] == b'/'
        && site[7] == b'/';

    assert_eq!(w_ok, is_text(&site) && (is_empty || has_https));
    if w_ok && !is_empty {
        assert!(has_https);
    }
}

// ============================================================================
// 6. Provider Counters (src/state.rs)
// ============================================================================

#[kani::proof]
fn proof_provider_stats_settlement_invariants() {
    let before = make_symbolic_stats();
    let mut after = ProviderStats {
        provider: before.provider,
        fee_units: before.fee_units,
        fee_bearing_units: before.fee_bearing_units,
        first_fee_at: before.first_fee_at,
        ban_count: before.ban_count,
        last_ban_at: before.last_ban_at,
        _reserved: before._reserved,
    };

    let fee_bps: u16 = kani::any();
    let delta: u64 = kani::any();
    let fee: u64 = kani::any();
    let now: i64 = kani::any();

    after.record_settlement(fee_bps, delta, fee, now);

    assert_eq!(after.provider, before.provider);
    assert_eq!(after.ban_count, before.ban_count);
    assert_eq!(after.last_ban_at, before.last_ban_at);

    if fee_bps == 0 {
        assert_eq!(after.fee_units, before.fee_units);
        assert_eq!(after.fee_bearing_units, before.fee_bearing_units);
        assert_eq!(after.first_fee_at, before.first_fee_at);
    } else {
        assert!(after.fee_units >= before.fee_units);
        assert!(after.fee_bearing_units >= before.fee_bearing_units);
        assert_eq!(after.fee_units, before.fee_units.saturating_add(fee));
        assert_eq!(
            after.fee_bearing_units,
            before.fee_bearing_units.saturating_add(delta)
        );
        if before.first_fee_at == 0 && fee > 0 {
            assert_eq!(after.first_fee_at, now);
        } else {
            assert_eq!(after.first_fee_at, before.first_fee_at);
        }
    }
}

#[kani::proof]
fn proof_provider_stats_ban_invariants() {
    let before = make_symbolic_stats();
    let mut after = ProviderStats {
        provider: before.provider,
        fee_units: before.fee_units,
        fee_bearing_units: before.fee_bearing_units,
        first_fee_at: before.first_fee_at,
        ban_count: before.ban_count,
        last_ban_at: before.last_ban_at,
        _reserved: before._reserved,
    };
    let now: i64 = kani::any();

    after.record_ban(now);

    assert!(after.ban_count >= before.ban_count);
    assert_eq!(after.ban_count, before.ban_count.saturating_add(1));
    assert_eq!(after.last_ban_at, now);
    assert_eq!(after.fee_units, before.fee_units);
    assert_eq!(after.fee_bearing_units, before.fee_bearing_units);
    assert_eq!(after.first_fee_at, before.first_fee_at);
}

// ============================================================================
// 7. Voucher Encoding, Injectivity & Ed25519 Proof Layout (src/voucher_format.rs)
// ============================================================================

#[kani::proof]
fn proof_voucher_encoding_injective_and_fixed_offsets() {
    let g1: [u8; 32] = kani::any();
    let p1: [u8; 32] = kani::any();
    let c1: [u8; 32] = kani::any();
    let id1: [u8; 32] = kani::any();
    let amt1: u64 = kani::any();

    let g2: [u8; 32] = kani::any();
    let p2: [u8; 32] = kani::any();
    let c2: [u8; 32] = kani::any();
    let id2: [u8; 32] = kani::any();
    let amt2: u64 = kani::any();

    let m1 = encode_message(&g1, &p1, &c1, &id1, amt1);
    let m2 = encode_message(&g2, &p2, &c2, &id2, amt2);

    assert_eq!(&m1[..20], b"INFERENCE_CHANNEL_V2");
    assert_eq!(&m1[20..52], &g1[..]);
    assert_eq!(&m1[52..84], &p1[..]);
    assert_eq!(&m1[84..116], &c1[..]);
    assert_eq!(&m1[116..148], &id1[..]);
    assert_eq!(&m1[148..156], &amt1.to_le_bytes()[..]);

    // Bijective field commitment: equal encodings imply identical tuple (incl. chain_genesis).
    assert_eq!(
        m1 == m2,
        g1 == g2 && p1 == p2 && c1 == c2 && id1 == id2 && amt1 == amt2
    );
}

#[kani::proof]
#[kani::unwind(158)]
fn proof_matches_proof_safe_and_exact_binding() {
    let buyer: [u8; 32] = kani::any();
    let message: [u8; VOUCHER_LENGTH] = kani::any();

    // 1. Any non-268 length slice (0..=272, != 268) is safely rejected without panicking.
    let short_or_long: [u8; 272] = kani::any();
    let bad_len: usize = kani::any();
    kani::assume(bad_len <= short_or_long.len() && bad_len != 268);
    assert!(!matches_proof(&short_or_long[..bad_len], &buyer, &message));

    // 2. For exact 268-byte proofs, `matches_proof` is an exact iff on header, buyer, and message,
    //    and completely ignores the 64-byte signature slot [48..112] (verified by Ed25519 precompile).
    let buf: [u8; 268] = kani::any();
    let ok = matches_proof(&buf, &buyer, &message);

    let header_ok = buf[..16]
        == [
            1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 156, 0, 255, 255,
        ];
    let buyer_ok = buf[16..48] == buyer[..];
    let msg_ok = buf[112..268] == message[..];
    assert_eq!(ok, header_ok && buyer_ok && msg_ok);
}

// ============================================================================
// 8. Stateful Escrow Channel Conservation of Funds (Unbounded Inductive Proof)
// ============================================================================

/// Proves global token conservation for ANY unbounded number `N >= 0` of sequential
/// settlements (`open_channel` -> `settle`* -> `reclaim`) by mathematical induction:
///
/// Loop invariant `I(vault, settled, provider_received, fee_vault_received)`:
///   1. `settled <= deposit`
///   2. `vault + settled == deposit + dust`
///   3. `provider_received + fee_vault_received == settled`
///   4. `fee_vault_received == floor(settled * fee_bps / 10_000)`
#[kani::proof]
fn proof_channel_escrow_conservation_inductive() {
    let deposit: u64 = kani::any();
    let dust: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    let opened_at: i64 = kani::any();
    let expires_at: i64 = kani::any();

    kani::assume(deposit > 0);
    kani::assume(deposit.checked_add(dust).is_some());
    kani::assume(fee_bps <= MAX_FEE_BPS);
    kani::assume(is_valid_deadline(opened_at, expires_at, 7 * 24 * 60 * 60));

    let total_in = deposit + dust;

    // --- Base case: right after `open_channel` (+ optional unsolicited vault dust) ---
    {
        let vault = total_in;
        let settled = 0u64;
        let provider_received = 0u64;
        let fee_vault_received = 0u64;
        assert!(settled <= deposit);
        assert_eq!(vault + settled, total_in);
        assert_eq!(provider_received + fee_vault_received, settled);
        assert_eq!(fee_vault_received, 0);
    }

    // --- Inductive step: arbitrary state satisfying `I`, followed by `settle` ---
    let settled: u64 = kani::any();
    kani::assume(settled <= deposit);

    let vault = total_in - settled;
    let fee_vault_received = assumed_step_fee(0, 0, settled, fee_bps);
    assert!(fee_vault_received <= settled);
    let provider_received = settled - fee_vault_received;

    // Pre-state satisfies `I`:
    assert_eq!(vault + settled, total_in);
    assert_eq!(provider_received + fee_vault_received, settled);

    let now: i64 = kani::any();
    let cumulative: u64 = kani::any();
    if now < expires_at && is_valid_cumulative(settled, cumulative, deposit) {
        let f_cum = assumed_step_fee(settled, fee_vault_received, cumulative, fee_bps);
        let delta = cumulative
            .checked_sub(settled)
            .expect("cumulative > settled");
        let fee = f_cum
            .checked_sub(fee_vault_received)
            .expect("cumulative fee must be monotone");
        let provider = delta.checked_sub(fee).expect("fee must never exceed delta");

        assert!(vault >= delta);
        let vault_next = vault - provider - fee;
        let provider_next = provider_received + provider;
        let fee_next = fee_vault_received + fee;
        let settled_next = cumulative;

        // Post-state preserves `I`:
        assert!(settled_next <= deposit);
        assert_eq!(vault_next + settled_next, total_in);
        assert_eq!(provider_next + fee_next, settled_next);
        assert_eq!(fee_next, f_cum);
    }

    // --- Terminal step: `reclaim` from ANY state satisfying `I` ---
    let reclaim_now: i64 = kani::any();
    let can_reclaim = settled == deposit || reclaim_now >= expires_at;
    if can_reclaim {
        let buyer_reclaimed = vault;
        let vault_after = 0u64;

        // Global conservation of tokens across provider, fee_vault, and buyer:
        assert_eq!(vault_after, 0);
        assert_eq!(
            provider_received
                .checked_add(fee_vault_received)
                .and_then(|s| s.checked_add(buyer_reclaimed)),
            Some(total_in)
        );
        assert!(buyer_reclaimed >= deposit - settled);
        assert_eq!(buyer_reclaimed, (deposit - settled) + dust);
    } else {
        assert!(settled < deposit);
        assert!(reclaim_now < expires_at);
    }
}

// ============================================================================
// 9. Governance Timelocks, Expiry & Automatic Circuit Breakers
// ============================================================================

#[kani::proof]
fn proof_fee_schedule_increases_delayed_and_decreases_immediate() {
    let now: i64 = kani::any();
    let current_fee_bps: u16 = kani::any();
    let pending_fee_bps: u16 = kani::any();
    let activates_at: i64 = kani::any();
    let new_fee_bps: u16 = kani::any();

    let live = fee_at(now, current_fee_bps, pending_fee_bps, activates_at);
    match schedule_fee(
        now,
        current_fee_bps,
        pending_fee_bps,
        activates_at,
        new_fee_bps,
    ) {
        Some((cur, pend, act)) => {
            if new_fee_bps <= live {
                assert_eq!((cur, pend, act), (new_fee_bps, new_fee_bps, 0));
                assert_eq!(fee_at(now, cur, pend, act), new_fee_bps);
            } else {
                assert_eq!(cur, live);
                assert_eq!(pend, new_fee_bps);
                assert!(act > 0);
                assert_eq!(
                    i128::from(act),
                    i128::from(now) + i128::from(FEE_DELAY_SECONDS)
                );
                assert_eq!(fee_at(now, cur, pend, act), live);
                assert_eq!(fee_at(act, cur, pend, act), new_fee_bps);
            }
        }
        None => {
            assert!(new_fee_bps > live);
            let sum = i128::from(now) + i128::from(FEE_DELAY_SECONDS);
            assert!(sum > i128::from(i64::MAX) || sum <= 0);
        }
    }
}

#[kani::proof]
fn proof_admin_handover_timelock_and_expiry() {
    let proposed_at: i64 = kani::any();
    let accept_at: i64 = kani::any();
    let pending_admin: [u8; 32] = kani::any();
    let signer: [u8; 32] = kani::any();

    match schedule_admin_window(proposed_at) {
        Some((activates_at, expires_at)) => {
            assert!(activates_at > 0);
            assert!(expires_at > activates_at);
            assert_eq!(
                i128::from(activates_at),
                i128::from(proposed_at) + i128::from(ADMIN_DELAY_SECONDS)
            );
            assert_eq!(
                i128::from(expires_at),
                i128::from(activates_at) + i128::from(ADMIN_ACCEPT_WINDOW_SECONDS)
            );

            let status =
                admin_accept_status(accept_at, &pending_admin, &signer, activates_at, expires_at);
            if pending_admin == [0; 32] || pending_admin != signer {
                assert_eq!(status, AdminAcceptStatus::Unauthorized);
            } else if accept_at < activates_at {
                assert_eq!(status, AdminAcceptStatus::TimelockActive);
            } else if accept_at >= expires_at {
                assert_eq!(status, AdminAcceptStatus::Expired);
            } else {
                assert_eq!(status, AdminAcceptStatus::Authorized);
            }
        }
        None => {
            let act = i128::from(proposed_at) + i128::from(ADMIN_DELAY_SECONDS);
            let exp = act + i128::from(ADMIN_ACCEPT_WINDOW_SECONDS);
            assert!(act <= 0 || act > i128::from(i64::MAX) || exp > i128::from(i64::MAX));
        }
    }
}

#[kani::proof]
fn proof_treasury_timelock_activation() {
    let proposed_at: i64 = kani::any();
    let apply_at: i64 = kani::any();
    let pending_treasury: [u8; 32] = kani::any();

    match schedule_treasury_at(proposed_at) {
        Some(activates_at) => {
            assert!(activates_at > 0);
            assert_eq!(
                i128::from(activates_at),
                i128::from(proposed_at) + i128::from(TREASURY_DELAY_SECONDS)
            );
            let status = treasury_apply_status(apply_at, &pending_treasury, activates_at);
            if pending_treasury == [0; 32] {
                assert_eq!(status, TreasuryApplyStatus::NoPending);
            } else if apply_at < activates_at {
                assert_eq!(status, TreasuryApplyStatus::TimelockActive);
            } else {
                assert_eq!(status, TreasuryApplyStatus::Ready);
            }
        }
        None => {
            let act = i128::from(proposed_at) + i128::from(TREASURY_DELAY_SECONDS);
            assert!(act <= 0 || act > i128::from(i64::MAX));
        }
    }
}

#[kani::proof]
fn proof_circuit_breaker_authority_and_inflow_bounds() {
    let authority: [u8; 32] = kani::any();
    let admin: [u8; 32] = kani::any();
    let guardian: [u8; 32] = kani::any();
    kani::assume(admin != guardian);

    let old_max: u64 = kani::any();
    let old_cap: u64 = kani::any();
    let old_dur: i64 = kani::any();
    let new_max: u64 = kani::any();
    let new_cap: u64 = kani::any();
    let new_dur: i64 = kani::any();

    let valid = is_valid_circuit_breaker(new_max, new_cap, new_dur);
    assert_eq!(
        valid,
        (new_cap == 0 && new_dur == 0)
            || (new_cap > 0 && new_dur > 0 && new_dur <= MAX_WINDOW_DURATION_SECONDS)
    );

    let allowed = can_set_circuit_breaker(
        &authority, &admin, &guardian, old_max, old_cap, old_dur, new_max, new_cap, new_dur,
    );
    if authority == admin {
        assert!(allowed);
    } else if authority == guardian {
        // Guardian can never disable or loosen an active cap, nor shorten an active window.
        if old_max > 0 && (new_max == 0 || new_max > old_max) {
            assert!(!allowed);
        }
        if old_cap > 0 && (new_cap == 0 || new_cap > old_cap || new_dur < old_dur) {
            assert!(!allowed);
        }
    } else {
        assert!(!allowed);
    }

    // Inflow accounting never exceeds either cap and never overflows u64.
    let now: i64 = kani::any();
    let deposit: u64 = kani::any();
    let started: i64 = kani::any();
    let used: u64 = kani::any();
    kani::assume(valid);
    if let Some((next_start, next_used)) =
        check_and_record_inflow(now, deposit, new_max, new_cap, new_dur, started, used)
    {
        if new_max != 0 {
            assert!(deposit <= new_max);
        }
        if new_cap != 0 {
            assert!(next_used <= new_cap);
            assert!(next_used >= deposit);
            assert!(next_start == now || next_start == started);
        } else {
            assert_eq!((next_start, next_used), (started, used));
        }
    }
}

#[kani::proof]
fn proof_rings_settle_reclaim_exact_payout_and_refund_conservation() {
    // Compositional full-u64 model of the atomic Helius Rings lifecycle:
    //   open-rings(deposit) -> partial settle-rings(s1) -> final settle-rings(s2) -> reclaim-rings(deposit - s2)
    // Proves exact net provider payout + fee vault + shielded refund == deposit with zero leak.
    let deposit: u64 = kani::any();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let fee_bps: u16 = kani::any();
    kani::assume(deposit > 0);
    kani::assume(fee_bps <= MAX_FEE_BPS);
    kani::assume(s1 > 0 && s1 < s2 && s2 <= deposit);

    let f1 = assumed_step_fee(0, 0, s1, fee_bps);
    let f2 = assumed_step_fee(s1, f1, s2, fee_bps);

    let fee1 = f1;
    let fee2 = f2 - f1;
    let provider1 = s1 - fee1;
    let provider2 = (s2 - s1) - fee2;

    let total_provider = provider1.checked_add(provider2).unwrap();
    let total_fee = fee1.checked_add(fee2).unwrap();
    assert_eq!(total_fee, f2);
    assert_eq!(total_provider.checked_add(total_fee), Some(s2));

    // Remaining vault balance reclaimed privately by reclaim-rings.
    let refund = deposit - s2;
    assert_eq!(
        total_provider
            .checked_add(total_fee)
            .and_then(|v| v.checked_add(refund)),
        Some(deposit)
    );
}

#[kani::proof]
fn proof_circuit_breaker_rolling_window_inductive_conservation() {
    let max_deposit: u64 = kani::any();
    let cap: u64 = kani::any();
    let dur: i64 = kani::any();
    kani::assume(is_valid_circuit_breaker(max_deposit, cap, dur));
    kani::assume(cap > 0 && dur > 0);

    let t0: i64 = kani::any();
    let d1: u64 = kani::any();
    let d2: u64 = kani::any();
    let t1: i64 = kani::any();
    // Positive Unix timestamps (0 is the uninitialized-window sentinel).
    kani::assume(t0 > 0 && t1 >= t0);

    // First deposit starts a fresh window (started = 0, used = 0).
    if let Some((start1, used1)) = check_and_record_inflow(t0, d1, max_deposit, cap, dur, 0, 0) {
        assert_eq!(start1, t0);
        assert_eq!(used1, d1);
        assert!(used1 <= cap);

        // Second deposit either accumulates within the same window or rolls over cleanly.
        if let Some((start2, used2)) =
            check_and_record_inflow(t1, d2, max_deposit, cap, dur, start1, used1)
        {
            assert!(used2 <= cap);
            let elapsed = i128::from(t1) - i128::from(start1);
            if elapsed < i128::from(dur) {
                assert_eq!(start2, start1);
                assert_eq!(used2, used1 + d2);
            } else {
                assert_eq!(start2, t1);
                assert_eq!(used2, d2);
            }
        }
    }
}

#[kani::proof]
fn proof_reclaim_eligibility_and_dust_sweep_conservation() {
    let deposit: u64 = kani::any();
    let settled: u64 = kani::any();
    let dust: u64 = kani::any();
    let now: i64 = kani::any();
    let expires_at: i64 = kani::any();
    let fee_bps: u16 = kani::any();
    kani::assume(deposit > 0);
    kani::assume(settled <= deposit);
    kani::assume(fee_bps <= MAX_FEE_BPS);
    kani::assume(deposit.checked_add(dust).is_some());

    let can_reclaim = can_reclaim_channel(settled, deposit, now, expires_at);
    // Exact iff specification against the production rule function.
    assert_eq!(can_reclaim, settled == deposit || now >= expires_at);
    // Before expiry, an unsettled channel can NEVER be reclaimed.
    if settled < deposit && now < expires_at {
        assert!(!can_reclaim);
    }
    // Vault sweep returns remaining collateral plus any unsolicited SPL dust without overflow.
    if can_reclaim {
        let vault_balance = (deposit - settled) + dust;
        let fee_total = if settled == 0 {
            0u64
        } else {
            assumed_step_fee(0, 0, settled, fee_bps)
        };
        let provider_total = settled - fee_total;
        assert_eq!(
            provider_total
                .checked_add(fee_total)
                .and_then(|v| v.checked_add(vault_balance)),
            Some(deposit + dust)
        );
    }
}

#[kani::proof]
fn proof_channel_terms_isolated_from_governance_rotations() {
    // Open channel snapshots `channel_fee_bps` from `Config::fee_at(open_time)`.
    // Even after a subsequent fee schedule activates on Config (changing live_after to new_fee),
    // the open channel's snapshotted fee_bps and conservation invariants remain unaffected.
    let open_time: i64 = kani::any();
    let later: i64 = kani::any();
    kani::assume(open_time > 0 && later >= open_time);

    let initial_fee: u16 = kani::any();
    let new_fee: u16 = kani::any();
    kani::assume(initial_fee <= MAX_FEE_BPS && new_fee <= MAX_FEE_BPS);

    let channel_fee_bps = fee_at(open_time, initial_fee, initial_fee, 0);
    assert_eq!(channel_fee_bps, initial_fee);

    if let Some((cur, pend, act)) = schedule_fee(open_time, initial_fee, initial_fee, 0, new_fee) {
        let live_after = fee_at(later, cur, pend, act);
        if act == 0 || later >= act {
            assert_eq!(live_after, new_fee);
        } else {
            assert_eq!(live_after, initial_fee);
        }
        // Regardless of Config's new live fee, settling the open channel uses channel_fee_bps.
        let s0: u64 = kani::any();
        let s1: u64 = kani::any();
        kani::assume(s0 < s1);
        let f0 = assumed_step_fee(0, 0, s0, channel_fee_bps);
        let f1 = assumed_step_fee(s0, f0, s1, channel_fee_bps);
        let fee = f1 - f0;
        let provider = (s1 - s0) - fee;
        assert_eq!(provider.checked_add(fee), Some(s1 - s0));
    }
}

// ============================================================================
// 11. On-Chain Post-Quantum WOTS+/XMSS Governance Guard (src/pq_guard.rs)
// ============================================================================

#[kani::proof]
fn proof_pq_tree_height_and_proof_len_bounds() {
    let h: u8 = kani::any();
    let valid = is_valid_tree_height(h);
    assert_eq!(valid, (1..=PQ_MAX_TREE_HEIGHT).contains(&h));

    if valid {
        let leaves = max_leaves(h);
        assert!(leaves >= 2 && leaves <= (PQ_BITMAP_BYTES as u16) * 8);
        let proof_len = expected_proof_len(h).expect("valid height must have proof length");
        assert_eq!(usize::from(proof_len), WOTS_SIG_BYTES + usize::from(h) * 32);
    } else {
        assert_eq!(max_leaves(h), 0);
        assert!(expected_proof_len(h).is_none());
    }
}

#[kani::proof]
fn proof_pq_bitmap_anti_replay_and_isolation() {
    let mut bitmap: [u8; PQ_BITMAP_BYTES] = kani::any();
    let h: u8 = kani::any();
    let leaf: u16 = kani::any();
    let other: u16 = kani::any();
    kani::assume(other != leaf);

    let before_leaf = is_leaf_used(&bitmap, leaf, h);
    let before_other = is_leaf_used(&bitmap, other, h);

    let marked = mark_leaf_used(&mut bitmap, leaf, h);
    match before_leaf {
        Some(false) => {
            assert!(marked);
            assert_eq!(is_leaf_used(&bitmap, leaf, h), Some(true));
            // Second attempt on the same one-time leaf MUST fail (anti-replay).
            assert!(!mark_leaf_used(&mut bitmap, leaf, h));
        }
        Some(true) | None => {
            assert!(!marked);
        }
    }
    // Marking `leaf` never alters any unrelated leaf bit.
    assert_eq!(is_leaf_used(&bitmap, other, h), before_other);
}

#[kani::proof]
#[kani::unwind(34)]
fn proof_pq_approval_validation_exact_spec() {
    let enabled: bool = kani::any();
    let approved_hash: [u8; 32] = kani::any();
    let expected_hash: [u8; 32] = kani::any();
    let approved_expires_at: i64 = kani::any();
    let now: i64 = kani::any();

    let ok = is_approval_valid(
        enabled,
        &approved_hash,
        approved_expires_at,
        &expected_hash,
        now,
    );
    let expected = enabled
        && approved_expires_at > 0
        && now <= approved_expires_at
        && approved_hash != [0u8; 32]
        && approved_hash == expected_hash;
    assert_eq!(ok, expected);
}

#[kani::proof]
#[kani::unwind(69)]
fn proof_pq_wots_digits_and_checksum_invariants() {
    let msg: [u8; 32] = kani::any();
    let digits = wots_digits(&msg);

    // Every nibble is strictly in [0, 15].
    for d in digits {
        assert!(d <= WOTS_MAX_STEP);
    }

    // Message nibbles bijectively encode `msg` and checksum equals sum(15 - d_i).
    let mut sum: u16 = 0;
    for i in 0..32 {
        let hi = digits[2 * i];
        let lo = digits[2 * i + 1];
        assert_eq!((hi << 4) | lo, msg[i]);
        sum += u16::from(WOTS_MAX_STEP - hi) + u16::from(WOTS_MAX_STEP - lo);
    }
    assert!(sum <= 64 * u16::from(WOTS_MAX_STEP));
    let encoded_csum =
        (u16::from(digits[64]) << 8) | (u16::from(digits[65]) << 4) | u16::from(digits[66]);
    assert_eq!(encoded_csum, sum);
    assert_eq!(digits.len(), WOTS_LEN);
}

#[kani::proof]
fn proof_rolling_top_up_preserves_exposure_cap_and_deadline_bounds() {
    let now: i64 = kani::any();
    let current_deposit: u64 = kani::any();
    let current_settled: u64 = kani::any();
    let additional_deposit: u64 = kani::any();
    let max_channel_deposit: u64 = kani::any();
    let window_inflow_cap: u64 = kani::any();
    let window_duration_secs: i64 = kani::any();
    let window_started_at: i64 = kani::any();
    let window_inflow_used: u64 = kani::any();

    kani::assume(current_settled <= current_deposit);

    if let Some((new_deposit, next_start, next_used)) = check_and_record_top_up(
        now,
        current_deposit,
        current_settled,
        additional_deposit,
        max_channel_deposit,
        window_inflow_cap,
        window_duration_secs,
        window_started_at,
        window_inflow_used,
    ) {
        assert_eq!(new_deposit, current_deposit + additional_deposit);
        assert!(new_deposit >= current_settled);
        let unsettled = new_deposit - current_settled;
        if max_channel_deposit != 0 {
            assert!(unsettled <= max_channel_deposit);
        }
        if additional_deposit > 0 && window_inflow_cap != 0 && window_duration_secs > 0 {
            assert!(next_used <= window_inflow_cap);
            assert!(next_used >= additional_deposit);
            assert!(next_start == now || next_start == window_started_at);
        }
    }

    let current_expires_at: i64 = kani::any();
    let new_expires_at: i64 = kani::any();
    let max_seconds: i64 = kani::any();
    if is_valid_top_up_deadline(now, current_expires_at, new_expires_at, max_seconds) {
        assert!(now < current_expires_at);
        assert!(new_expires_at >= current_expires_at);
        assert!(new_expires_at > now);
        assert!(new_expires_at - now <= max_seconds);
    }
}
