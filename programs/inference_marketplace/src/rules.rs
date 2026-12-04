pub(crate) const MAX_FEE_BPS: u16 = 1_000;
const FEE_DENOMINATOR: u128 = 10_000;

pub(crate) const FEE_DELAY_SECONDS: i64 = 24 * 60 * 60;
pub(crate) const TREASURY_DELAY_SECONDS: i64 = 24 * 60 * 60;
pub(crate) const ADMIN_DELAY_SECONDS: i64 = 48 * 60 * 60;
pub(crate) const ADMIN_ACCEPT_WINDOW_SECONDS: i64 = 7 * 24 * 60 * 60;
pub(crate) const MAX_WINDOW_DURATION_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminAcceptStatus {
    Authorized,
    Unauthorized,
    TimelockActive,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreasuryApplyStatus {
    Ready,
    NoPending,
    TimelockActive,
}

pub(crate) fn is_valid_deadline(now: i64, expires_at: i64, max_seconds: i64) -> bool {
    expires_at
        .checked_sub(now)
        .is_some_and(|duration| duration > 0 && duration <= max_seconds)
}

pub(crate) fn fee_at(
    now: i64,
    current_fee_bps: u16,
    pending_fee_bps: u16,
    activates_at: i64,
) -> u16 {
    if activates_at != 0 && now >= activates_at {
        pending_fee_bps
    } else {
        current_fee_bps
    }
}

/// Decreases (and setting back to the live fee to cancel a pending hike) take effect immediately.
/// Increases wait `FEE_DELAY_SECONDS`, with `0` strictly reserved for "no pending schedule".
pub(crate) fn schedule_fee(
    now: i64,
    current_fee_bps: u16,
    pending_fee_bps: u16,
    activates_at: i64,
    new_fee_bps: u16,
) -> Option<(u16, u16, i64)> {
    let live = fee_at(now, current_fee_bps, pending_fee_bps, activates_at);
    if new_fee_bps <= live {
        Some((new_fee_bps, new_fee_bps, 0))
    } else {
        let next_activates_at = now.checked_add(FEE_DELAY_SECONDS)?;
        if next_activates_at <= 0 {
            return None;
        }
        Some((live, new_fee_bps, next_activates_at))
    }
}

pub(crate) fn schedule_admin_window(now: i64) -> Option<(i64, i64)> {
    let activates_at = now.checked_add(ADMIN_DELAY_SECONDS)?;
    if activates_at <= 0 {
        return None;
    }
    let expires_at = activates_at.checked_add(ADMIN_ACCEPT_WINDOW_SECONDS)?;
    Some((activates_at, expires_at))
}

pub(crate) fn admin_accept_status(
    now: i64,
    pending_admin: &[u8; 32],
    signer: &[u8; 32],
    activates_at: i64,
    expires_at: i64,
) -> AdminAcceptStatus {
    if pending_admin == &[0; 32] || pending_admin != signer {
        return AdminAcceptStatus::Unauthorized;
    }
    if activates_at <= 0 || expires_at <= activates_at {
        return AdminAcceptStatus::Expired;
    }
    if now < activates_at {
        return AdminAcceptStatus::TimelockActive;
    }
    if now >= expires_at {
        return AdminAcceptStatus::Expired;
    }
    AdminAcceptStatus::Authorized
}

pub(crate) fn schedule_treasury_at(now: i64) -> Option<i64> {
    let activates_at = now.checked_add(TREASURY_DELAY_SECONDS)?;
    if activates_at <= 0 {
        return None;
    }
    Some(activates_at)
}

pub(crate) fn treasury_apply_status(
    now: i64,
    pending_treasury: &[u8; 32],
    activates_at: i64,
) -> TreasuryApplyStatus {
    if pending_treasury == &[0; 32] || activates_at <= 0 {
        return TreasuryApplyStatus::NoPending;
    }
    if now < activates_at {
        return TreasuryApplyStatus::TimelockActive;
    }
    TreasuryApplyStatus::Ready
}

pub(crate) fn is_valid_circuit_breaker(
    _max_channel_deposit: u64,
    window_inflow_cap: u64,
    window_duration_secs: i64,
) -> bool {
    if window_inflow_cap == 0 {
        window_duration_secs == 0
    } else {
        window_duration_secs > 0 && window_duration_secs <= MAX_WINDOW_DURATION_SECONDS
    }
}

/// Admin may set any valid limits. Guardian may only tighten (or leave unchanged) active limits,
/// and may never loosen or disable an existing limit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn can_set_circuit_breaker(
    authority: &[u8; 32],
    admin: &[u8; 32],
    guardian: &[u8; 32],
    old_max_deposit: u64,
    old_window_cap: u64,
    old_window_duration: i64,
    new_max_deposit: u64,
    new_window_cap: u64,
    new_window_duration: i64,
) -> bool {
    if authority == admin {
        return true;
    }
    if authority != guardian {
        return false;
    }
    let deposit_tightened =
        old_max_deposit == 0 || (new_max_deposit != 0 && new_max_deposit <= old_max_deposit);
    let window_tightened = old_window_cap == 0
        || (new_window_cap != 0
            && new_window_cap <= old_window_cap
            && new_window_duration >= old_window_duration);
    deposit_tightened && window_tightened
}

/// Enforces `max_channel_deposit` and the optional rolling window inflow cap on `open_channel`.
/// Returns the updated `(window_started_at, window_inflow_used)` on success, or `None` if tripped.
pub(crate) fn check_and_record_inflow(
    now: i64,
    deposit: u64,
    max_channel_deposit: u64,
    window_inflow_cap: u64,
    window_duration_secs: i64,
    window_started_at: i64,
    window_inflow_used: u64,
) -> Option<(i64, u64)> {
    if max_channel_deposit != 0 && deposit > max_channel_deposit {
        return None;
    }
    if window_inflow_cap == 0 || window_duration_secs <= 0 {
        return Some((window_started_at, window_inflow_used));
    }
    let reset = window_started_at == 0
        || now
            .checked_sub(window_started_at)
            .is_some_and(|elapsed| elapsed >= window_duration_secs);
    let (start, used) = if reset {
        (now, 0)
    } else {
        (window_started_at, window_inflow_used)
    };
    let next_used = used.checked_add(deposit)?;
    if next_used > window_inflow_cap {
        return None;
    }
    Some((start, next_used))
}

/// Enforces `max_channel_deposit` against the channel's unsettled vault exposure
/// (`new_deposit - current_settled`) and counts `additional_deposit` against the rolling inflow cap.
/// Returns `(new_deposit, window_started_at, window_inflow_used)` on success.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_and_record_top_up(
    now: i64,
    current_deposit: u64,
    current_settled: u64,
    additional_deposit: u64,
    max_channel_deposit: u64,
    window_inflow_cap: u64,
    window_duration_secs: i64,
    window_started_at: i64,
    window_inflow_used: u64,
) -> Option<(u64, i64, u64)> {
    let new_deposit = current_deposit.checked_add(additional_deposit)?;
    let unsettled = new_deposit.checked_sub(current_settled)?;
    if max_channel_deposit != 0 && unsettled > max_channel_deposit {
        return None;
    }
    if additional_deposit == 0 || window_inflow_cap == 0 || window_duration_secs <= 0 {
        return Some((new_deposit, window_started_at, window_inflow_used));
    }
    let reset = window_started_at == 0
        || now
            .checked_sub(window_started_at)
            .is_some_and(|elapsed| elapsed >= window_duration_secs);
    let (start, used) = if reset {
        (now, 0)
    } else {
        (window_started_at, window_inflow_used)
    };
    let next_used = used.checked_add(additional_deposit)?;
    if next_used > window_inflow_cap {
        return None;
    }
    Some((new_deposit, start, next_used))
}

/// Validates a rolling channel top-up deadline: cannot shorten the existing deadline,
/// and cannot extend past `now + max_seconds`.
pub(crate) fn is_valid_top_up_deadline(
    now: i64,
    current_expires_at: i64,
    new_expires_at: i64,
    max_seconds: i64,
) -> bool {
    now < current_expires_at
        && new_expires_at >= current_expires_at
        && is_valid_deadline(now, new_expires_at, max_seconds)
}

pub(crate) fn can_set_restriction(
    authority: &[u8; 32],
    admin: &[u8; 32],
    guardian: &[u8; 32],
    restricting: bool,
) -> bool {
    authority == admin || (restricting && authority == guardian)
}

pub(crate) fn is_valid_verifier(
    verifier: &[u8; 32],
    admin: &[u8; 32],
    guardian: &[u8; 32],
    curator: &[u8; 32],
) -> bool {
    verifier != &[0; 32] && verifier != admin && verifier != guardian && verifier != curator
}

pub(crate) fn is_valid_guardian(
    guardian: &[u8; 32],
    admin: &[u8; 32],
    verifier: &[u8; 32],
    curator: &[u8; 32],
) -> bool {
    guardian != &[0; 32] && guardian != admin && guardian != verifier && guardian != curator
}

pub(crate) fn is_valid_admin(
    admin: &[u8; 32],
    guardian: &[u8; 32],
    verifier: &[u8; 32],
    curator: &[u8; 32],
) -> bool {
    admin != &[0; 32] && admin != guardian && admin != verifier && admin != curator
}

pub(crate) fn is_valid_curator(
    curator: &[u8; 32],
    admin: &[u8; 32],
    guardian: &[u8; 32],
    verifier: &[u8; 32],
) -> bool {
    curator == &[0; 32] || (curator != admin && curator != guardian && curator != verifier)
}

/// The admin may appoint, clear and void. The guardian may only clear, and never void.
pub(crate) fn can_set_curator(
    authority: &[u8; 32],
    admin: &[u8; 32],
    guardian: &[u8; 32],
    clearing: bool,
    voiding: bool,
) -> bool {
    authority == admin || (clearing && !voiding && authority == guardian)
}

pub(crate) fn is_current_attestation(
    record_epoch: u64,
    current_epoch: u64,
    expires_at: i64,
    now: i64,
) -> bool {
    record_epoch == current_epoch && now < expires_at
}

pub(crate) fn is_current_grant(
    curator: &[u8; 32],
    grant_epoch: u64,
    current_epoch: u64,
    expires_at: i64,
    now: i64,
) -> bool {
    curator != &[0; 32] && expires_at != 0 && grant_epoch == current_epoch && now < expires_at
}

pub(crate) fn is_free_slot(expires_at: i64, grant_epoch: u64, current_epoch: u64) -> bool {
    expires_at == 0 || grant_epoch != current_epoch
}

/// Length of printable ASCII (0x20 to 0x7E) before the zero padding, if only zeros follow.
fn text_len(bytes: &[u8]) -> Option<usize> {
    let len = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let (text, padding) = bytes.split_at(len);
    (text.iter().all(|byte| (0x20..=0x7e).contains(byte)) && padding.iter().all(|&byte| byte == 0))
        .then_some(len)
}

pub(crate) fn is_text(bytes: &[u8]) -> bool {
    text_len(bytes).is_some()
}

/// 2 or more bytes of `a-z0-9`, then zero padding. No hyphen, no uppercase.
/// The array it is checked in bounds the length, 16 bytes for a label name.
pub(crate) fn is_label_name(name: &[u8]) -> bool {
    let len = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    len >= 2
        && name[..len]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && name[len..].iter().all(|&byte| byte == 0)
}

/// 1 or more bytes of printable ASCII, then zero padding.
pub(crate) fn is_meaning(meaning: &[u8]) -> bool {
    text_len(meaning).is_some_and(|len| len > 0)
}

/// Two uppercase letters, or two zero bytes for "not stated".
pub(crate) fn is_jurisdiction(code: &[u8; 2]) -> bool {
    code == &[0, 0] || code.iter().all(|byte| byte.is_ascii_uppercase())
}

/// Printable ASCII that is empty or starts with `https://`.
pub(crate) fn is_website(website: &[u8]) -> bool {
    text_len(website).is_some_and(|len| len == 0 || website[..len].starts_with(b"https://"))
}

pub(crate) fn is_valid_cumulative(settled: u64, cumulative: u64, deposit: u64) -> bool {
    cumulative <= deposit && cumulative > settled
}

pub(crate) fn can_reclaim_channel(settled: u64, deposit: u64, now: i64, expires_at: i64) -> bool {
    settled == deposit || now >= expires_at
}

pub(crate) struct SettlementAmounts {
    pub(crate) delta: u64,
    pub(crate) fee: u64,
    pub(crate) provider: u64,
}

fn fee_for(units: u64, fee_bps: u16) -> Option<u64> {
    let numerator = u128::from(units).checked_mul(u128::from(fee_bps))?;
    u64::try_from(numerator / FEE_DENOMINATOR).ok()
}

pub(crate) fn settlement_amounts(
    settled: u64,
    cumulative: u64,
    fee_bps: u16,
) -> Option<SettlementAmounts> {
    // A cumulative fee rounds the same way even if the provider settles in parts.
    let fee = fee_for(cumulative, fee_bps)?.checked_sub(fee_for(settled, fee_bps)?)?;
    let delta = cumulative.checked_sub(settled)?;
    let provider = delta.checked_sub(fee)?;
    Some(SettlementAmounts {
        delta,
        fee,
        provider,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_settlement_preserves_cumulative_rounding() {
        let first = settlement_amounts(0, 399, 250).unwrap();
        let second = settlement_amounts(399, 700, 250).unwrap();
        let whole = settlement_amounts(0, 700, 250).unwrap();

        assert_eq!(whole.fee, 17);
        assert_eq!(whole.provider, 683);
        assert_eq!(first.fee + second.fee, whole.fee);
        assert_eq!(first.provider + second.provider, whole.provider);
    }

    #[test]
    fn settlement_arithmetic_handles_maximum_principal() {
        for fee_bps in [0, MAX_FEE_BPS] {
            let whole = settlement_amounts(0, u64::MAX, fee_bps).unwrap();
            let first = settlement_amounts(0, u64::MAX - 1, fee_bps).unwrap();
            let last = settlement_amounts(u64::MAX - 1, u64::MAX, fee_bps).unwrap();

            assert_eq!(whole.delta, u64::MAX);
            assert_eq!(whole.fee + whole.provider, whole.delta);
            assert_eq!(first.fee + last.fee, whole.fee);
            assert_eq!(first.provider + last.provider, whole.provider);
        }
        assert!(settlement_amounts(0, u64::MAX, u16::MAX).is_none());
    }

    #[test]
    fn exhaustive_unit_step_contract_discharges_full_rounding_period() {
        for fee_bps in 0..=MAX_FEE_BPS {
            let mut prev = fee_for(0, fee_bps).expect("zero units never overflows");
            assert_eq!(prev, 0);
            for r in 0..10_000u64 {
                let next = fee_for(r + 1, fee_bps).expect("period step never overflows");
                assert!(next >= prev && next - prev <= 1, "r={r} fee_bps={fee_bps}");
                prev = next;
            }
            assert_eq!(prev, u64::from(fee_bps));
        }
    }

    #[test]
    fn deadline_rejects_overflow_and_nonpositive_duration() {
        assert!(is_valid_deadline(i64::MIN, i64::MIN + 1, 1));
        assert!(is_valid_deadline(i64::MAX - 1, i64::MAX, 1));
        assert!(!is_valid_deadline(i64::MIN, i64::MAX, i64::MAX));
        assert!(!is_valid_deadline(i64::MAX, i64::MIN, i64::MAX));
        assert!(!is_valid_deadline(i64::MAX, i64::MAX, 1));
        assert!(!is_valid_deadline(0, 2, 1));
    }

    const ADMIN: [u8; 32] = [1; 32];
    const GUARDIAN: [u8; 32] = [2; 32];
    const VERIFIER: [u8; 32] = [3; 32];
    const CURATOR: [u8; 32] = [4; 32];

    fn padded<const N: usize>(text: &[u8]) -> [u8; N] {
        let mut out = [0; N];
        out[..text.len()].copy_from_slice(text);
        out
    }

    #[test]
    fn fee_increases_wait_and_decreases_apply_immediately() {
        assert_eq!(schedule_fee(100, 250, 0, 0, 500), Some((250, 500, 86_500)));
        // Lowering or cancelling back to live fee applies immediately.
        assert_eq!(
            schedule_fee(200, 250, 500, 86_500, 250),
            Some((250, 250, 0))
        );
        assert_eq!(
            schedule_fee(200, 250, 500, 86_500, 100),
            Some((100, 100, 0))
        );
        // Overflow rejected.
        assert_eq!(schedule_fee(i64::MAX, 250, 0, 0, 500), None);
    }

    #[test]
    fn admin_and_treasury_timelocks_enforce_exact_windows() {
        let (act, exp) = schedule_admin_window(100).unwrap();
        assert_eq!(act, 100 + ADMIN_DELAY_SECONDS);
        assert_eq!(exp, act + ADMIN_ACCEPT_WINDOW_SECONDS);
        assert_eq!(
            admin_accept_status(act - 1, &CURATOR, &CURATOR, act, exp),
            AdminAcceptStatus::TimelockActive
        );
        assert_eq!(
            admin_accept_status(act, &CURATOR, &CURATOR, act, exp),
            AdminAcceptStatus::Authorized
        );
        assert_eq!(
            admin_accept_status(exp - 1, &CURATOR, &CURATOR, act, exp),
            AdminAcceptStatus::Authorized
        );
        assert_eq!(
            admin_accept_status(exp, &CURATOR, &CURATOR, act, exp),
            AdminAcceptStatus::Expired
        );
        assert_eq!(
            admin_accept_status(act, &[0; 32], &CURATOR, act, exp),
            AdminAcceptStatus::Unauthorized
        );

        let t_act = schedule_treasury_at(100).unwrap();
        assert_eq!(t_act, 100 + TREASURY_DELAY_SECONDS);
        assert_eq!(
            treasury_apply_status(t_act - 1, &CURATOR, t_act),
            TreasuryApplyStatus::TimelockActive
        );
        assert_eq!(
            treasury_apply_status(t_act, &CURATOR, t_act),
            TreasuryApplyStatus::Ready
        );
        assert_eq!(
            treasury_apply_status(t_act, &[0; 32], t_act),
            TreasuryApplyStatus::NoPending
        );
    }

    #[test]
    fn circuit_breaker_guardian_tightens_only_and_inflow_resets_per_window() {
        assert!(is_valid_circuit_breaker(0, 0, 0));
        assert!(!is_valid_circuit_breaker(0, 0, 60));
        assert!(!is_valid_circuit_breaker(0, 1000, 0));
        assert!(is_valid_circuit_breaker(500, 1000, 3600));
        assert!(!is_valid_circuit_breaker(
            500,
            1000,
            MAX_WINDOW_DURATION_SECONDS + 1
        ));

        // Guardian can tighten or set a cap from uncapped, never loosen or disable.
        assert!(can_set_circuit_breaker(
            &GUARDIAN, &ADMIN, &GUARDIAN, 0, 0, 0, 1000, 5000, 3600
        ));
        assert!(can_set_circuit_breaker(
            &GUARDIAN, &ADMIN, &GUARDIAN, 1000, 5000, 3600, 500, 2000, 3600
        ));
        assert!(!can_set_circuit_breaker(
            &GUARDIAN, &ADMIN, &GUARDIAN, 1000, 5000, 3600, 0, 5000, 3600
        ));
        assert!(!can_set_circuit_breaker(
            &GUARDIAN, &ADMIN, &GUARDIAN, 1000, 5000, 3600, 1001, 5000, 3600
        ));
        assert!(!can_set_circuit_breaker(
            &GUARDIAN, &ADMIN, &GUARDIAN, 1000, 5000, 3600, 1000, 5000, 1800
        ));
        assert!(can_set_circuit_breaker(
            &ADMIN, &ADMIN, &GUARDIAN, 1000, 5000, 3600, 0, 0, 0
        ));

        // Window accounting
        assert_eq!(check_and_record_inflow(100, 600, 500, 0, 0, 0, 0), None);
        assert_eq!(
            check_and_record_inflow(100, 500, 500, 1000, 3600, 0, 0),
            Some((100, 500))
        );
        assert_eq!(
            check_and_record_inflow(200, 500, 500, 1000, 3600, 100, 500),
            Some((100, 1000))
        );
        assert_eq!(
            check_and_record_inflow(200, 1, 500, 1000, 3600, 100, 1000),
            None
        );
        // Window rolls over at 100 + 3600
        assert_eq!(
            check_and_record_inflow(3700, 500, 500, 1000, 3600, 100, 1000),
            Some((3700, 500))
        );
    }

    #[test]
    fn grant_is_current_only_for_the_live_curator_epoch_before_expiry() {
        let cases: [([u8; 32], u64, u64, i64, i64, bool); 10] = [
            (CURATOR, 1, 1, 100, 99, true),
            (CURATOR, 1, 1, 100, 100, false),
            (CURATOR, 1, 1, 100, 101, false),
            (CURATOR, 1, 1, 0, 0, false),
            (CURATOR, 1, 1, 0, -5, false),
            (CURATOR, 1, 2, 100, 99, false),
            (CURATOR, 2, 1, 100, 99, false),
            ([0; 32], 1, 1, 100, 99, false),
            (CURATOR, 1, 1, i64::MAX, i64::MAX - 1, true),
            (CURATOR, 1, 1, i64::MAX, i64::MAX, false),
        ];
        for (curator, grant_epoch, epoch, expires_at, now, current) in cases {
            assert_eq!(
                is_current_grant(&curator, grant_epoch, epoch, expires_at, now),
                current,
                "{grant_epoch} {epoch} {expires_at} {now}"
            );
        }
    }

    #[test]
    fn slot_is_free_when_empty_or_written_under_another_epoch() {
        assert!(is_free_slot(0, 1, 1));
        assert!(is_free_slot(0, 0, 1));
        assert!(is_free_slot(100, 1, 2));
        assert!(is_free_slot(100, 2, 1));
        assert!(!is_free_slot(100, 1, 1));
        assert!(!is_free_slot(-1, 1, 1));
    }

    #[test]
    fn curator_is_cleared_or_distinct_from_every_other_role() {
        assert!(is_valid_curator(&CURATOR, &ADMIN, &GUARDIAN, &VERIFIER));
        assert!(is_valid_curator(&[0; 32], &ADMIN, &GUARDIAN, &VERIFIER));
        assert!(!is_valid_curator(&ADMIN, &ADMIN, &GUARDIAN, &VERIFIER));
        assert!(!is_valid_curator(&GUARDIAN, &ADMIN, &GUARDIAN, &VERIFIER));
        assert!(!is_valid_curator(&VERIFIER, &ADMIN, &GUARDIAN, &VERIFIER));
    }

    #[test]
    fn verifier_is_distinct_from_every_other_role() {
        assert!(is_valid_verifier(&VERIFIER, &ADMIN, &GUARDIAN, &[0; 32]));
        assert!(is_valid_verifier(&VERIFIER, &ADMIN, &GUARDIAN, &CURATOR));
        assert!(!is_valid_verifier(&CURATOR, &ADMIN, &GUARDIAN, &CURATOR));
        assert!(!is_valid_verifier(&ADMIN, &ADMIN, &GUARDIAN, &[0; 32]));
        assert!(!is_valid_verifier(&GUARDIAN, &ADMIN, &GUARDIAN, &[0; 32]));
        assert!(!is_valid_verifier(&VERIFIER, &ADMIN, &GUARDIAN, &VERIFIER));
        assert!(!is_valid_verifier(&[0; 32], &ADMIN, &GUARDIAN, &[0; 32]));
    }

    #[test]
    fn guardian_is_distinct_from_every_other_role_and_never_zero() {
        assert!(is_valid_guardian(&GUARDIAN, &ADMIN, &VERIFIER, &[0; 32]));
        assert!(is_valid_guardian(&GUARDIAN, &ADMIN, &VERIFIER, &CURATOR));
        assert!(!is_valid_guardian(&[0; 32], &ADMIN, &VERIFIER, &CURATOR));
        assert!(!is_valid_guardian(&ADMIN, &ADMIN, &VERIFIER, &CURATOR));
        assert!(!is_valid_guardian(&VERIFIER, &ADMIN, &VERIFIER, &CURATOR));
        assert!(!is_valid_guardian(&CURATOR, &ADMIN, &VERIFIER, &CURATOR));
        assert!(!is_valid_guardian(&[0; 32], &ADMIN, &VERIFIER, &[0; 32]));
    }

    #[test]
    fn admin_is_distinct_from_every_other_role_and_never_zero() {
        assert!(is_valid_admin(&ADMIN, &GUARDIAN, &VERIFIER, &[0; 32]));
        assert!(is_valid_admin(&ADMIN, &GUARDIAN, &VERIFIER, &CURATOR));
        assert!(!is_valid_admin(&[0; 32], &GUARDIAN, &VERIFIER, &CURATOR));
        assert!(!is_valid_admin(&GUARDIAN, &GUARDIAN, &VERIFIER, &CURATOR));
        assert!(!is_valid_admin(&VERIFIER, &GUARDIAN, &VERIFIER, &CURATOR));
        assert!(!is_valid_admin(&CURATOR, &GUARDIAN, &VERIFIER, &CURATOR));
        assert!(!is_valid_admin(&[0; 32], &GUARDIAN, &VERIFIER, &[0; 32]));
    }

    #[test]
    fn only_the_admin_appoints_or_voids_and_the_guardian_only_clears() {
        let stranger = [9; 32];
        for clearing in [false, true] {
            for voiding in [false, true] {
                assert!(can_set_curator(
                    &ADMIN, &ADMIN, &GUARDIAN, clearing, voiding
                ));
                assert!(!can_set_curator(
                    &stranger, &ADMIN, &GUARDIAN, clearing, voiding
                ));
                assert!(!can_set_curator(
                    &VERIFIER, &ADMIN, &GUARDIAN, clearing, voiding
                ));
            }
        }
        assert!(can_set_curator(&GUARDIAN, &ADMIN, &GUARDIAN, true, false));
        assert!(!can_set_curator(&GUARDIAN, &ADMIN, &GUARDIAN, true, true));
        assert!(!can_set_curator(&GUARDIAN, &ADMIN, &GUARDIAN, false, false));
        assert!(!can_set_curator(&GUARDIAN, &ADMIN, &GUARDIAN, false, true));
    }

    #[test]
    fn label_names_are_lowercase_letters_and_digits_of_two_to_sixteen_bytes() {
        let valid: [&[u8]; 5] = [b"soc2", b"ab", b"00", b"hipaa", b"abcdefghijklmnop"];
        for name in valid {
            assert!(is_label_name(&padded::<16>(name)), "{name:?}");
        }
        let invalid: [&[u8]; 9] = [
            b"",
            b"a",
            b"SOC2",
            b"soc-2",
            b"soc 2",
            b"soc_2",
            b"soc2!",
            "caf\u{e9}".as_bytes(),
            b"a\x1bb",
        ];
        for name in invalid {
            assert!(!is_label_name(&padded::<16>(name)), "{name:?}");
        }
        assert!(!is_label_name(&[0; 16]));
        let mut gap = padded::<16>(b"soc2");
        gap[8] = b'x';
        assert!(!is_label_name(&gap), "text after the padding");
        assert!(!is_label_name(&padded::<16>(b"ab\0c")));
    }

    #[test]
    fn text_is_printable_ascii_then_zero_padding() {
        assert!(is_text(&[0; 64]));
        assert!(is_text(&padded::<64>(b"Acme Compute, Inc. (EU)")));
        assert!(is_text(&[b' '; 64]));
        assert!(is_text(&[b'~'; 64]));
        for bad in [0x1b_u8, 0x0a, 0x09, 0x7f, 0x80, 0xff] {
            let mut text = padded::<64>(b"Acme");
            text[2] = bad;
            assert!(!is_text(&text), "{bad:#x}");
        }
        let mut gap = padded::<64>(b"Acme");
        gap[10] = b'x';
        assert!(!is_text(&gap), "text after the padding");
        assert!(is_meaning(&padded::<64>(b"SOC 2 Type II")));
        assert!(!is_meaning(&[0; 64]), "a meaning is never empty");
        assert!(!is_meaning(&padded::<64>(b"line\nbreak")));
    }

    #[test]
    fn jurisdiction_is_two_capitals_or_two_zeros() {
        assert!(is_jurisdiction(b"US"));
        assert!(is_jurisdiction(&[0, 0]));
        for bad in [*b"us", *b"U1", *b"U ", [b'U', 0], [0, b'S'], [0xc3, 0x89]] {
            assert!(!is_jurisdiction(&bad), "{bad:?}");
        }
    }

    #[test]
    fn website_is_empty_or_https() {
        assert!(is_website(&[0; 96]));
        assert!(is_website(&padded::<96>(b"https://acme.example/trust")));
        for bad in [
            &b"http://acme.example"[..],
            b"ftp://acme.example",
            b"HTTPS://acme.example",
            b" https://acme.example",
            b"javascript:alert(1)",
            b"https://acme.example/\x1b[2J",
        ] {
            assert!(!is_website(&padded::<96>(bad)), "{bad:?}");
        }
    }
}
