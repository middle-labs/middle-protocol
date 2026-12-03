mod common;

use anchor_lang::{prelude::Address, Discriminator};
use anchor_spl::token::spl_token as token;
use common::*;
use inference_marketplace::{
    AdminChanged, AdminProposed, CircuitBreakerChanged, FeeScheduled, FeesWithdrawn,
    GuardianChanged, MarketplaceError as E, PausedChanged, ProviderBanChanged, TreasuryChanged,
    TreasuryProposed, VerifierChanged, CONFIG_VERSION, ID,
};
use litesvm::types::TransactionResult;
use solana_keypair::Keypair;
use solana_program_pack::Pack;
use solana_signer::Signer;

fn fresh_eoa() -> Address {
    Keypair::new().pubkey()
}

fn fresh_pda(seed: u8) -> Address {
    Address::find_program_address(&[b"custom-vault", &[seed]], &PROXY_ID).0
}

fn base64_decode(text: &str) -> Vec<u8> {
    let (mut out, mut accumulator, mut bits) = (vec![], 0_u32, 0);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            other => panic!("not base64: {other}"),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    out
}

/// The payload of every `Program data:` log line of a successful transaction.
fn emitted(result: &TransactionResult) -> Vec<Vec<u8>> {
    let meta = result.as_ref().expect("the transaction must succeed");
    meta.logs
        .iter()
        .filter_map(|line| line.strip_prefix("Program data: "))
        .map(base64_decode)
        .collect()
}

fn event(discriminator: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    [discriminator, &fields.concat()].concat()
}

fn unchanged(market: &Market, before_cfg: &Option<Vec<u8>>, before_gov: &Option<Vec<u8>>) {
    assert_eq!(&market.data(&market.config), before_cfg);
    assert_eq!(&market.data(&market.governance), before_gov);
}

#[test]
fn initialize_creates_versioned_config_governance_queue_and_fee_vault() {
    let market = Market::new();
    let config = market.config_state();
    let gov = market.governance_state();
    assert_eq!(config.version, CONFIG_VERSION);
    assert_eq!(config.admin, market.admin_vault);
    assert_eq!(config.guardian, market.guardian_vault);
    assert_eq!(config.treasury, market.treasury_vault);
    assert_eq!(config.max_channel_deposit, 0);
    assert_eq!(config.window_inflow_cap, 0);
    assert!(!config.pq_guard_enabled);
    assert_eq!(config._reserved, [0; 15]);
    assert_eq!(gov.version, CONFIG_VERSION);
    assert_eq!(gov.pending_admin, Address::default());
    assert_eq!(gov.admin_activates_at, 0);
    assert_eq!(gov.admin_expires_at, 0);
    assert_eq!(gov.pending_treasury, Address::default());
    assert_eq!(gov.treasury_activates_at, 0);
    assert_eq!(gov.chain_genesis, CHAIN_GENESIS);
    assert_eq!(gov._reserved, [0; 32]);

    assert_eq!(market.fee_vault, fee_vault_address(&market.mint));
    let account = market
        .svm
        .get_account(&market.fee_vault)
        .expect("fee vault");
    assert_eq!(account.owner, TOKEN);
    let vault = token::state::Account::unpack(&account.data).unwrap();
    assert_eq!(vault.mint, market.mint);
    assert_eq!(vault.owner, market.config);
    assert_eq!(vault.amount, 0);
}

#[test]
fn privileged_instructions_reject_direct_top_level_calls_and_require_cpi() {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 10_000).unwrap();

    let caller = market.stranger.pubkey();
    let provider = market.provider.pubkey();
    let direct_attempts = [
        market.set_paused_ix(caller, true),
        market.set_fee_ix(caller, 500),
        market.set_verifier_ix(caller, fresh_eoa()),
        market.set_guardian_ix(caller, fresh_pda(10)),
        market.set_curator_ix(caller, fresh_pda(11), false),
        market.propose_treasury_ix(caller, fresh_pda(12)),
        market.apply_treasury_ix(caller),
        market.propose_admin_ix(caller, fresh_pda(13)),
        market.accept_admin_ix(caller),
        market.set_circuit_breaker_ix(caller, 500, 1_000, 3_600),
        market.ban_ix(caller, provider, true),
    ];
    for attempt in direct_attempts {
        fails_with(
            send(&mut market.svm, &market.stranger, &[], &[attempt]),
            0,
            E::CpiRequired,
        );
    }

    // DefineLabel, SetLabel, ClearLabel, and SetProviderInfo pin `admin`/`curator` to the off-curve
    // PDA in account constraints (making a direct top-level signature cryptographically impossible,
    // while any direct EOA call is refused with Unauthorized before reaching the handler).
    let direct_clear = market.clear_label_ix(caller, provider, 0);
    fails_with(
        send(&mut market.svm, &market.stranger, &[], &[direct_clear]),
        0,
        E::Unauthorized,
    );
}

#[test]
fn guardian_treasury_and_admin_changes_are_admin_only() {
    let mut market = Market::new();
    let before_cfg = market.data(&market.config);
    let before_gov = market.data(&market.governance);
    for role in [
        Role::Guardian,
        Role::Verifier,
        Role::Curator,
        Role::Stranger,
    ] {
        let who = market.key(role);
        let attempts = [
            market.set_guardian_ix(who, fresh_pda(20)),
            market.propose_treasury_ix(who, fresh_pda(21)),
            market.propose_treasury_ix(who, Address::default()),
            market.apply_treasury_ix(who),
            market.propose_admin_ix(who, fresh_pda(22)),
            market.propose_admin_ix(who, Address::default()),
            market.set_fee_ix(who, 500),
            market.set_verifier_ix(who, fresh_eoa()),
        ];
        for attempt in attempts {
            fails_with(market.send_cpi_as(role, &[attempt]), 0, E::Unauthorized);
            unchanged(&market, &before_cfg, &before_gov);
        }
    }
}

#[test]
fn guardian_rotation_refuses_eoa_zero_and_every_other_role() {
    let mut market = Market::new();
    market.appoint_curator();
    let before_cfg = market.data(&market.config);
    let before_gov = market.data(&market.governance);
    let admin = market.admin_vault;

    // On-curve EOAs are rejected with MultisigRequired.
    for eoa in [fresh_eoa(), market.verifier.pubkey()] {
        let attempt = market.set_guardian_ix(admin, eoa);
        fails_with(
            market.send_as(Role::Admin, &[attempt]),
            0,
            E::MultisigRequired,
        );
        unchanged(&market, &before_cfg, &before_gov);
    }

    // Zero (on-curve -> MultisigRequired) or colliding off-curve roles (-> InvalidValue).
    let zero_attempt = market.set_guardian_ix(admin, Address::default());
    market.send_as(Role::Admin, &[zero_attempt]).unwrap_err();
    for bad in [admin, market.curator_vault] {
        let attempt = market.set_guardian_ix(admin, bad);
        fails_with(market.send_as(Role::Admin, &[attempt]), 0, E::InvalidValue);
        unchanged(&market, &before_cfg, &before_gov);
    }
}

#[test]
fn a_rotated_out_guardian_can_no_longer_restrict_and_the_new_one_can() {
    let mut market = Market::new();
    market.appoint_curator();
    market.attest(60_000);
    let old = market.guardian_vault;
    let successor = market.alt_vault;
    let admin = market.admin_vault;

    let rotate = market.set_guardian_ix(admin, successor);
    let result = market.send_as(Role::Admin, &[rotate]);
    assert_eq!(
        emitted(&result),
        vec![event(
            GuardianChanged::DISCRIMINATOR,
            &[successor.as_ref(), admin.as_ref()]
        )]
    );
    assert_eq!(market.config_state().guardian, successor);

    // The rotated-out guardian vault can neither pause, nor ban, nor clear the curator.
    let pause = market.set_paused_ix(old, true);
    fails_with(market.send_as(Role::Guardian, &[pause]), 0, E::Unauthorized);
    assert!(!market.config_state().paused);
    fails_with(market.ban(Role::Guardian, true), 0, E::Unauthorized);
    let clear = market.set_curator_ix(old, Address::default(), false);
    fails_with(market.send_as(Role::Guardian, &[clear]), 0, E::Unauthorized);
    assert_eq!(market.config_state().curator, market.curator_vault);
    market.open(0, 100_000, 250).unwrap();

    // The new guardian holds the emergency powers, and emits PausedChanged / ProviderBanChanged.
    let pause = market.set_paused_ix(successor, true);
    let res = market.send_as(Role::AltVault, &[pause]);
    assert_eq!(
        emitted(&res),
        vec![event(
            PausedChanged::DISCRIMINATOR,
            &[&[1], successor.as_ref()]
        )]
    );
    assert!(market.config_state().paused);
    market.open(1, 100_000, 250).unwrap_err();
    let resume = market.set_paused_ix(successor, false);
    fails_with(
        market.send_as(Role::AltVault, &[resume]),
        0,
        E::Unauthorized,
    );
    let resume = market.set_paused_ix(admin, false);
    let res = market.send_as(Role::Admin, &[resume]);
    assert_eq!(
        emitted(&res),
        vec![event(PausedChanged::DISCRIMINATOR, &[&[0], admin.as_ref()])]
    );
    assert!(!market.config_state().paused);

    let ban = market.ban_ix(successor, market.provider.pubkey(), true);
    let res = market.send_as(Role::AltVault, &[ban]);
    assert_eq!(
        emitted(&res),
        vec![event(
            ProviderBanChanged::DISCRIMINATOR,
            &[
                market.provider.pubkey().as_ref(),
                &[1],
                &1_u32.to_le_bytes(),
                successor.as_ref(),
            ]
        )]
    );
}

#[test]
fn treasury_rotation_enforces_24h_timelock_cancel_and_emits_events() {
    let mut market = Market::new();
    let admin = market.admin_vault;
    let before_cfg = market.data(&market.config);
    let before_gov = market.data(&market.governance);

    // Program ID refused.
    let bad = market.propose_treasury_ix(admin, ID);
    fails_with(market.send_as(Role::Admin, &[bad]), 0, E::InvalidValue);
    unchanged(&market, &before_cfg, &before_gov);

    // Apply with nothing pending fails NoPendingProposal.
    let apply = market.apply_treasury_ix(admin);
    fails_with(
        market.send_as(Role::Admin, &[apply]),
        0,
        E::NoPendingProposal,
    );

    // Propose an off-curve treasury PDA at t=100 -> activates at 100 + 24h.
    let next_treasury = fresh_pda(30);
    let propose = market.propose_treasury_ix(admin, next_treasury);
    let result = market.send_as(Role::Admin, &[propose]);
    let expected_at = 100 + TREASURY_DELAY;
    assert_eq!(
        emitted(&result),
        vec![event(
            TreasuryProposed::DISCRIMINATOR,
            &[
                next_treasury.as_ref(),
                &expected_at.to_le_bytes(),
                admin.as_ref()
            ]
        )]
    );
    assert_eq!(market.config_state().treasury, market.treasury_vault);
    assert_eq!(market.governance_state().pending_treasury, next_treasury);
    assert_eq!(market.governance_state().treasury_activates_at, expected_at);

    // 1 second before timelock elapses -> TimelockActive.
    market.clock(expected_at - 1);
    let apply = market.apply_treasury_ix(admin);
    fails_with(market.send_as(Role::Admin, &[apply]), 0, E::TimelockActive);
    assert_eq!(market.config_state().treasury, market.treasury_vault);

    // Cancelling with zero clears proposal so apply fails NoPendingProposal even after 24h.
    let cancel = market.propose_treasury_ix(admin, Address::default());
    let result = market.send_as(Role::Admin, &[cancel]);
    assert_eq!(
        emitted(&result),
        vec![event(
            TreasuryProposed::DISCRIMINATOR,
            &[
                Address::default().as_ref(),
                &0_i64.to_le_bytes(),
                admin.as_ref()
            ]
        )]
    );
    market.clock(expected_at + 10);
    let apply = market.apply_treasury_ix(admin);
    fails_with(
        market.send_as(Role::Admin, &[apply]),
        0,
        E::NoPendingProposal,
    );

    // Re-propose and apply exactly at activation time.
    let propose = market.propose_treasury_ix(admin, next_treasury);
    market.send_as(Role::Admin, &[propose]).unwrap();
    let activate_at = (expected_at + 10) + TREASURY_DELAY;
    market.clock(activate_at);
    let apply = market.apply_treasury_ix(admin);
    let result = market.send_as(Role::Admin, &[apply]);
    assert_eq!(
        emitted(&result),
        vec![event(
            TreasuryChanged::DISCRIMINATOR,
            &[next_treasury.as_ref(), admin.as_ref()]
        )]
    );
    assert_eq!(market.config_state().treasury, next_treasury);
    assert_eq!(
        market.governance_state().pending_treasury,
        Address::default()
    );
    assert_eq!(market.governance_state().treasury_activates_at, 0);
}

#[test]
fn admin_handover_enforces_48h_timelock_7d_expiry_and_preserves_upgrade_authority() {
    let mut market = Market::new();
    market.appoint_curator();
    let old = market.admin_vault;
    let successor = market.alt_vault;
    let program_data = Address::find_program_address(&[ID.as_ref()], &LOADER).0;
    let authority_before = market.data(&program_data).unwrap();
    assert_eq!(&authority_before[13..45], market.deployer.pubkey().as_ref());

    // On-curve EOA proposal fails MultisigRequired; colliding off-curve roles fail InvalidValue.
    let eoa_prop = market.propose_admin_ix(old, fresh_eoa());
    fails_with(
        market.send_as(Role::Admin, &[eoa_prop]),
        0,
        E::MultisigRequired,
    );
    for bad in [market.guardian_vault, market.curator_vault] {
        let attempt = market.propose_admin_ix(old, bad);
        fails_with(market.send_as(Role::Admin, &[attempt]), 0, E::InvalidValue);
    }

    // Propose at t=100 -> activates at 100 + 48h, expires at 100 + 48h + 7d.
    let propose = market.propose_admin_ix(old, successor);
    let result = market.send_as(Role::Admin, &[propose]);
    let act = 100 + ADMIN_DELAY;
    let exp = act + ADMIN_WINDOW;
    assert_eq!(
        emitted(&result),
        vec![event(
            AdminProposed::DISCRIMINATOR,
            &[
                successor.as_ref(),
                &act.to_le_bytes(),
                &exp.to_le_bytes(),
                old.as_ref(),
            ]
        )]
    );

    // Wrong signer fails Unauthorized even during timelock.
    for role in [Role::Admin, Role::Guardian, Role::Curator, Role::AltVault2] {
        let accept = market.accept_admin_ix(market.key(role));
        fails_with(market.send_as(role, &[accept]), 0, E::Unauthorized);
    }

    // Proposed successor before 48h fails TimelockActive.
    market.clock(act - 1);
    let early = market.accept_admin_ix(successor);
    fails_with(
        market.send_as(Role::AltVault, &[early]),
        0,
        E::TimelockActive,
    );

    // Proposed successor at or after expiry fails ProposalExpired.
    market.clock(exp);
    let late = market.accept_admin_ix(successor);
    fails_with(
        market.send_as(Role::AltVault, &[late]),
        0,
        E::ProposalExpired,
    );
    assert_eq!(market.config_state().admin, old);

    // Re-propose and accept inside the [activates_at, expires_at) window.
    let propose = market.propose_admin_ix(old, successor);
    market.send_as(Role::Admin, &[propose]).unwrap();
    market.clock(exp + ADMIN_DELAY);
    let accept = market.accept_admin_ix(successor);
    let result = market.send_as(Role::AltVault, &[accept]);
    assert_eq!(
        emitted(&result),
        vec![event(
            AdminChanged::DISCRIMINATOR,
            &[successor.as_ref(), old.as_ref()]
        )]
    );
    assert_eq!(market.config_state().admin, successor);
    assert_eq!(market.governance_state().pending_admin, Address::default());
    // Loader upgrade authority did not move.
    assert_eq!(market.data(&program_data).unwrap(), authority_before);

    // Old admin is completely stripped; new admin holds full power.
    let old_fee = market.set_fee_ix(old, 500);
    fails_with(market.send_as(Role::Admin, &[old_fee]), 0, E::Unauthorized);
    let new_ver = market.set_verifier_ix(successor, fresh_eoa());
    let res = market.send_as(Role::AltVault, &[new_ver]);
    assert_eq!(emitted(&res)[0][..8], VerifierChanged::DISCRIMINATOR[..8]);
}

#[test]
fn acceptance_rechecks_roles_as_they_stand_at_accept_time() {
    for case in ["guardian", "curator"] {
        let mut market = Market::new();
        let admin = market.admin_vault;
        let successor = market.alt_vault;
        let propose = market.propose_admin_ix(admin, successor);
        market.send_as(Role::Admin, &[propose]).unwrap();

        let collide = match case {
            "guardian" => market.set_guardian_ix(admin, successor),
            _ => market.set_curator_ix(admin, successor, false),
        };
        market.send_as(Role::Admin, &[collide]).unwrap();

        market.clock(100 + ADMIN_DELAY);
        let accept = market.accept_admin_ix(successor);
        fails_with(
            market.send_as(Role::AltVault, &[accept]),
            0,
            E::InvalidValue,
        );
        assert_eq!(market.config_state().admin, admin, "{case}");
    }
}

#[test]
fn fee_increases_wait_24h_and_decreases_apply_immediately_with_events() {
    let mut market = Market::new();
    let admin = market.admin_vault;

    // Increase 250 -> 500 schedules 24h ahead and emits FeeScheduled.
    let hike = market.set_fee_ix(admin, 500);
    let res = market.send_as(Role::Admin, &[hike]);
    let act = 100 + DAY;
    assert_eq!(
        emitted(&res),
        vec![event(
            FeeScheduled::DISCRIMINATOR,
            &[
                &250_u16.to_le_bytes(),
                &500_u16.to_le_bytes(),
                &act.to_le_bytes(),
                admin.as_ref(),
            ]
        )]
    );
    let cfg = market.config_state();
    assert_eq!(
        (cfg.fee_bps, cfg.pending_fee_bps, cfg.fee_activates_at),
        (250, 500, act)
    );

    // Lowering or cancelling back to 100 takes effect immediately (activates_at = 0).
    let cut = market.set_fee_ix(admin, 100);
    let res = market.send_as(Role::Admin, &[cut]);
    assert_eq!(
        emitted(&res),
        vec![event(
            FeeScheduled::DISCRIMINATOR,
            &[
                &100_u16.to_le_bytes(),
                &100_u16.to_le_bytes(),
                &0_i64.to_le_bytes(),
                admin.as_ref(),
            ]
        )]
    );
    let cfg = market.config_state();
    assert_eq!(
        (cfg.fee_bps, cfg.pending_fee_bps, cfg.fee_activates_at),
        (100, 100, 0)
    );
}

#[test]
fn circuit_breaker_caps_new_deposits_and_guardian_can_only_tighten() {
    let mut market = Market::new();
    market.attest(10_000);
    let admin = market.admin_vault;
    let guardian = market.guardian_vault;

    // Guardian sets initial per-channel cap = 1_000 and 1h window cap = 1_500.
    let set = market.set_circuit_breaker_ix(guardian, 1_000, 1_500, 3_600);
    let res = market.send_as(Role::Guardian, &[set]);
    assert_eq!(
        emitted(&res),
        vec![event(
            CircuitBreakerChanged::DISCRIMINATOR,
            &[
                &1_000_u64.to_le_bytes(),
                &1_500_u64.to_le_bytes(),
                &3_600_i64.to_le_bytes(),
                guardian.as_ref(),
            ]
        )]
    );

    // Guardian cannot loosen or disable caps.
    for bad in [
        market.set_circuit_breaker_ix(guardian, 1_001, 1_500, 3_600),
        market.set_circuit_breaker_ix(guardian, 0, 1_500, 3_600),
        market.set_circuit_breaker_ix(guardian, 1_000, 1_501, 3_600),
        market.set_circuit_breaker_ix(guardian, 1_000, 0, 0),
        market.set_circuit_breaker_ix(guardian, 1_000, 1_500, 1_800),
    ] {
        fails_with(market.send_as(Role::Guardian, &[bad]), 0, E::Unauthorized);
    }

    // Deposit above max_channel_deposit trips CircuitBreakerTripped.
    fails_with(
        market.open_with_deposit(0, 1_001, 5_000, 250),
        0,
        E::CircuitBreakerTripped,
    );
    // Deposit of 1_000 fits both per-channel and window caps.
    market.open_with_deposit(0, 1_000, 5_000, 250).unwrap();
    // Second deposit of 600 pushes window inflow to 1_600 > 1_500 -> tripped!
    fails_with(
        market.open_with_deposit(1, 600, 5_000, 250),
        0,
        E::CircuitBreakerTripped,
    );
    // Existing channel still settles & reclaims even while window is saturated!
    market.settle(0, 400).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 390);

    // After the 1h window rolls over (t = 100 + 3600 = 3700), 600 succeeds.
    market.clock(3_700);
    market.open_with_deposit(1, 600, 5_000, 250).unwrap();

    // Admin can disable the circuit breaker cleanly.
    let disable = market.set_circuit_breaker_ix(admin, 0, 0, 0);
    market.send_as(Role::Admin, &[disable]).unwrap();
    market.open_with_deposit(2, 2_000, 5_000, 250).unwrap();
}

#[test]
fn withdraw_fees_pays_off_curve_treasury_pda_and_follows_timelocked_rotation() {
    let mut market = Market::new();
    market.attest(80_000);
    market.open(0, 200_000, 250).unwrap();
    market.settle(0, 399).unwrap();
    assert_eq!(market.balance(market.fee_vault), 9);
    assert_eq!(market.balance(market.treasury_tokens), 0);

    // Anyone may sweep fees to the off-curve treasury PDA's canonical ATA.
    let withdraw = market.withdraw_fees_ix(market.treasury_tokens);
    let result = market.send_as(Role::Stranger, &[withdraw]);
    assert_eq!(
        emitted(&result),
        vec![event(
            FeesWithdrawn::DISCRIMINATOR,
            &[market.treasury_vault.as_ref(), &9_u64.to_le_bytes()]
        )]
    );
    assert_eq!(market.balance(market.fee_vault), 0);
    assert_eq!(market.balance(market.treasury_tokens), 9);

    // Empty vault is a successful no-op.
    let withdraw = market.withdraw_fees_ix(market.treasury_tokens);
    let result = market.send_as(Role::Stranger, &[withdraw]);
    assert!(emitted(&result).is_empty());

    // Propose & apply a new off-curve treasury after 24h timelock.
    market.settle(0, 700).unwrap();
    let new_treasury = fresh_pda(44);
    let propose = market.propose_treasury_ix(market.admin_vault, new_treasury);
    market.send_as(Role::Admin, &[propose]).unwrap();
    market.clock(100 + TREASURY_DELAY);
    let apply = market.apply_treasury_ix(market.admin_vault);
    market.send_as(Role::Admin, &[apply]).unwrap();

    let new_tokens =
        create_token_account(&mut market.svm, &market.deployer, market.mint, new_treasury);
    let stale = market.withdraw_fees_ix(market.treasury_tokens);
    fails_with(
        market.send_as(Role::Stranger, &[stale]),
        0,
        E::InvalidTokenAccount,
    );
    let withdraw = market.withdraw_fees_ix(new_tokens);
    market.send_as(Role::Stranger, &[withdraw]).unwrap();
    assert_eq!(market.balance(new_tokens), 8);
    assert_eq!(market.balance(market.fee_vault), 0);
}

#[test]
fn a_broken_treasury_account_never_blocks_a_payout() {
    for variant in ["closed", "reassigned"] {
        let mut market = Market::new();
        // Rotate treasury to an EOA whose ATA we can close/reassign to test resilience.
        let owner = market.treasury_eoa.pubkey();
        let eoa_tokens =
            create_token_account(&mut market.svm, &market.deployer, market.mint, owner);
        let propose = market.propose_treasury_ix(market.admin_vault, owner);
        market.send_as(Role::Admin, &[propose]).unwrap();
        market.clock(100 + TREASURY_DELAY);
        let apply = market.apply_treasury_ix(market.admin_vault);
        market.send_as(Role::Admin, &[apply]).unwrap();

        market.attest(80_000 + TREASURY_DELAY);
        market.open(0, 200_000, 250).unwrap();

        let break_account = if variant == "closed" {
            token::instruction::close_account(
                &TOKEN,
                &eoa_tokens,
                &market.deployer.pubkey(),
                &owner,
                &[],
            )
            .unwrap()
        } else {
            token::instruction::set_authority(
                &TOKEN,
                &eoa_tokens,
                Some(&market.stranger.pubkey()),
                token::instruction::AuthorityType::AccountOwner,
                &owner,
                &[],
            )
            .unwrap()
        };
        send(
            &mut market.svm,
            &market.deployer,
            &[&market.treasury_eoa],
            &[break_account],
        )
        .unwrap();

        // Provider is paid and fee lands safely in fee_vault.
        market.settle(0, 399).unwrap();
        assert_eq!(market.balance(market.provider_tokens), 390, "{variant}");
        assert_eq!(market.balance(market.fee_vault), 9, "{variant}");
        let withdraw = market.withdraw_fees_ix(eoa_tokens);
        market.send_as(Role::Stranger, &[withdraw]).unwrap_err();
    }
}

#[test]
fn settlement_names_no_treasury_account() {
    let market = Market::new();
    let settle = market.settle_ix(0, 700);
    let named: Vec<Address> = settle.accounts.iter().map(|meta| meta.pubkey).collect();
    assert!(!named.contains(&market.treasury_vault));
    assert!(!named.contains(&market.treasury_tokens));
    assert!(named.contains(&market.fee_vault));
}
