//! Kani formal verification harnesses for `untethered-protocol` (off-chain pricing,
//! two-phase voucher increment rules, and 124-byte `INFERENCE_CHANNEL_V1` encoding).
//!
//! Run via: `cargo kani -p untethered-protocol --output-format terse -j 4`

use crate::manifest::{charge_for_units, price_usage_units, TokenUsage};
use crate::payment::{
    encode_voucher_message, judge_increment, IncrementClaim, IncrementVerdict, VOUCHER_DOMAIN,
    VOUCHER_LENGTH,
};

const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
const TOKENS_PER_MILLION: u128 = 1_000_000;

#[kani::proof]
fn proof_judge_increment_exact_spec_and_no_overflow() {
    let baseline: u64 = kani::any();
    let max_charge: u64 = kani::any();
    let amount: u64 = kani::any();
    let cumulative: u64 = kani::any();
    let paid: u64 = kani::any();
    let deposit: u64 = kani::any();

    let verdict = judge_increment(IncrementClaim {
        baseline,
        max_charge,
        amount,
        cumulative,
        paid,
        deposit,
    });

    let cap_end = baseline.checked_add(max_charge);
    let expected_ok = match cap_end {
        None => false,
        Some(end) => {
            amount > 0
                && end <= deposit
                && cumulative > baseline
                && cumulative <= end
                && paid >= baseline
                && paid.checked_add(amount) == Some(cumulative)
        }
    };

    assert_eq!(verdict == IncrementVerdict::Ok, expected_ok);

    // A journal-position hint is returned ONLY when structural bounds pass and journal position disagrees.
    if let IncrementVerdict::Refused { recorded: Some(r) } = verdict {
        assert_eq!(r, paid);
        let end = cap_end.unwrap();
        assert!(amount > 0 && end <= deposit && cumulative > baseline && cumulative <= end);
        assert!(paid < baseline || paid.checked_add(amount) != Some(cumulative));
    }
}

#[kani::proof]
fn proof_two_phase_metered_billing_conservation_and_cap() {
    // Models the 2-phase REST inference flow:
    //   Phase 1 (`start`):   voucher advances by `min_charge`
    //   Phase 2 (`release`): voucher advances by `total - min_charge` (if `total > min_charge`)
    let baseline: u64 = kani::any();
    let max_charge: u64 = kani::any();
    let deposit: u64 = kani::any();
    let min_charge: u64 = kani::any();
    let total: u64 = kani::any();

    kani::assume(min_charge > 0);
    kani::assume(total >= min_charge && total <= max_charge);
    kani::assume(
        baseline
            .checked_add(max_charge)
            .is_some_and(|end| end <= deposit),
    );

    // Phase 1: start voucher from `paid = baseline`.
    let c1 = baseline + min_charge;
    let v1 = judge_increment(IncrementClaim {
        baseline,
        max_charge,
        amount: min_charge,
        cumulative: c1,
        paid: baseline,
        deposit,
    });
    assert_eq!(v1, IncrementVerdict::Ok);

    // Replaying Phase 1 after journaling `c1` must be refused with recorded position `c1`.
    let replay1 = judge_increment(IncrementClaim {
        baseline,
        max_charge,
        amount: min_charge,
        cumulative: c1,
        paid: c1,
        deposit,
    });
    assert_eq!(replay1, IncrementVerdict::Refused { recorded: Some(c1) });

    // Phase 2: release voucher for remainder when `total > min_charge`.
    if total > min_charge {
        let remainder = total - min_charge;
        let c2 = baseline + total;
        let v2 = judge_increment(IncrementClaim {
            baseline,
            max_charge,
            amount: remainder,
            cumulative: c2,
            paid: c1,
            deposit,
        });
        assert_eq!(v2, IncrementVerdict::Ok);
        assert!(c2 <= deposit);
        assert_eq!(c2 - baseline, total);

        // Replaying Phase 2 after journaling `c2` must be refused.
        let replay2 = judge_increment(IncrementClaim {
            baseline,
            max_charge,
            amount: remainder,
            cumulative: c2,
            paid: c2,
            deposit,
        });
        assert_eq!(replay2, IncrementVerdict::Refused { recorded: Some(c2) });
    }
}

#[kani::proof]
fn proof_voucher_encoding_matches_anchor_and_injective() {
    let g1: [u8; 32] = kani::any();
    let p1: [u8; 32] = kani::any();
    let c1: [u8; 32] = kani::any();
    let id1: [u8; 32] = kani::any();
    let amt1: u64 = kani::any();

    let m1 = encode_voucher_message(&g1, &p1, &c1, &id1, amt1);
    assert_eq!(m1.len(), VOUCHER_LENGTH);
    assert_eq!(&m1[..20], &VOUCHER_DOMAIN);
    assert_eq!(&m1[20..52], &g1);
    assert_eq!(&m1[52..84], &p1);
    assert_eq!(&m1[84..116], &c1);
    assert_eq!(&m1[116..148], &id1);
    assert_eq!(&m1[148..], &amt1.to_le_bytes());

    let g2: [u8; 32] = kani::any();
    let p2: [u8; 32] = kani::any();
    let c2: [u8; 32] = kani::any();
    let id2: [u8; 32] = kani::any();
    let amt2: u64 = kani::any();
    let m2 = encode_voucher_message(&g2, &p2, &c2, &id2, amt2);
    assert_eq!(m1 == m2, (g1, p1, c1, id1, amt1) == (g2, p2, c2, id2, amt2));
}

#[kani::proof]
fn proof_price_usage_exact_ceiling_and_overflow_safety() {
    // Exercises all 4 disjoint buckets simultaneously across exact rounding boundaries
    // (0, sub-unit rounding up to 1, exact 1_000_000 multiple, +1 past 1_000_000, multi-bucket carry).
    let (r_in, r_out, r_cr, r_cw) = (290_000u64, 990_000u64, 29_000u64, 290_000u64);
    let input = u64::from(kani::any::<u8>());
    let output = u64::from(kani::any::<u8>());
    let cache_read = u64::from(kani::any::<u8>());
    let cache_write = u64::from(kani::any::<u8>());

    let usage = TokenUsage {
        input,
        output,
        cache_read,
        cache_write,
    };

    let charge = price_usage_units(r_in, r_out, r_cr, r_cw, usage).unwrap();
    let numerator = u128::from(input) * u128::from(r_in)
        + u128::from(output) * u128::from(r_out)
        + u128::from(cache_read) * u128::from(r_cr)
        + u128::from(cache_write) * u128::from(r_cw);

    if numerator == 0 {
        assert_eq!(charge, 0);
    } else {
        assert!(charge >= 1);
        let upper = u128::from(charge) * TOKENS_PER_MILLION;
        let lower = u128::from(charge - 1) * TOKENS_PER_MILLION;
        assert!(lower < numerator && numerator <= upper);
    }
}

#[kani::proof]
fn proof_price_usage_rejects_unsafe_counts_and_u64_overflow() {
    // Any single bucket or 4-bucket sum above JS MAX_SAFE_INTEGER must always be rejected.
    let input: u64 = kani::any();
    let output: u64 = kani::any();
    let cache_read: u64 = kani::any();
    let cache_write: u64 = kani::any();
    let total = input
        .checked_add(output)
        .and_then(|v| v.checked_add(cache_read))
        .and_then(|v| v.checked_add(cache_write));
    kani::assume(total.is_none_or(|t| t > MAX_SAFE_INTEGER));
    let res = price_usage_units(
        1,
        1,
        1,
        1,
        TokenUsage {
            input,
            output,
            cache_read,
            cache_write,
        },
    );
    assert!(res.is_err());

    // Any valid token count whose weighted numerator exceeds u64::MAX * 1_000_000 must fail closed.
    let big_rate: u64 = kani::any();
    let big_tokens: u64 = kani::any();
    kani::assume(big_tokens <= MAX_SAFE_INTEGER);
    let max_numerator = u128::from(u64::MAX) * TOKENS_PER_MILLION;
    kani::assume(u128::from(big_tokens) * u128::from(big_rate) > max_numerator);
    let overflow_res = price_usage_units(
        big_rate,
        0,
        0,
        0,
        TokenUsage {
            input: big_tokens,
            output: 0,
            cache_read: 0,
            cache_write: 0,
        },
    );
    assert!(overflow_res.is_err());
}

#[kani::proof]
fn proof_charge_for_floor_dominance_and_positivity() {
    let (r_in, r_out, r_cr, r_cw) = (290_000u64, 990_000u64, 29_000u64, 290_000u64);
    let min_charge: u64 = kani::any();
    let input = u64::from(kani::any::<u8>());
    let output = u64::from(kani::any::<u8>());
    let cache_read = u64::from(kani::any::<u8>());
    let cache_write = u64::from(kani::any::<u8>());

    let usage = TokenUsage {
        input,
        output,
        cache_read,
        cache_write,
    };

    if min_charge == 0 {
        assert!(charge_for_units(r_in, r_out, r_cr, r_cw, 0, usage).is_err());
    } else {
        let charged = charge_for_units(r_in, r_out, r_cr, r_cw, min_charge, usage).unwrap();
        let numerator = u128::from(input) * u128::from(r_in)
            + u128::from(output) * u128::from(r_out)
            + u128::from(cache_read) * u128::from(r_cr)
            + u128::from(cache_write) * u128::from(r_cw);
        assert!(charged >= 1);
        assert!(charged >= min_charge);
        assert!(u128::from(charged) * TOKENS_PER_MILLION >= numerator);
        if charged > min_charge {
            assert!(u128::from(charged - 1) * TOKENS_PER_MILLION < numerator);
        }

        // Error propagation: invalid usage is rejected even when min_charge > 0.
        let invalid = TokenUsage {
            input: MAX_SAFE_INTEGER + 1,
            output: 0,
            cache_read: 0,
            cache_write: 0,
        };
        assert!(charge_for_units(r_in, r_out, r_cr, r_cw, min_charge, invalid).is_err());
    }
}
