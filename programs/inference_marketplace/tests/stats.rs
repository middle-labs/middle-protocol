mod common;

use anchor_lang::prelude::Address;
use anchor_spl::token::spl_token as token;
use common::*;
use inference_marketplace::{MarketplaceError as E, ID};
use solana_instruction::AccountMeta;
use solana_keypair::Keypair;
use solana_signer::Signer;

fn stats_bytes(market: &Market, provider: &Address) -> Vec<u8> {
    market.data(&stats_address(provider)).unwrap()
}

fn zeroed(stats: &inference_marketplace::ProviderStats, provider: Address) -> bool {
    (stats.provider, stats.fee_units, stats.fee_bearing_units) == (provider, 0, 0)
        && (stats.first_fee_at, stats.ban_count, stats.last_ban_at) == (0, 0, 0)
}

#[test]
fn register_creates_zeroed_stats_and_cannot_reset_them() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let account = market.svm.get_account(&market.provider_stats).unwrap();
    assert_eq!(account.owner, ID);
    assert_eq!(account.data.len(), 8 + 100);
    assert_eq!(
        account.lamports,
        market.svm.minimum_balance_for_rent_exemption(8 + 100)
    );
    assert!(zeroed(&market.stats_of(&provider), provider));
    // The provider paid for both accounts and the transaction fee, and nobody else did.
    let rents = market.svm.minimum_balance_for_rent_exemption(8 + 129)
        + market.svm.minimum_balance_for_rent_exemption(8 + 100);
    let spent = 2_000_000_000 - market.svm.get_balance(&provider).unwrap();
    assert_eq!(spent, rents + 5_000);

    // Put some numbers in, then try to register again.
    market.attest(400);
    market.open(0, 500, 250).unwrap();
    market.settle(0, 399).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.fee_bearing_units, stats.fee_units), (399, 9));
    let stats_before = stats_bytes(&market, &provider);
    let record_before = market.data(&market.provider_record);
    let again = register_ix(&provider);
    market.send_as(Role::Provider, &[again]).unwrap_err();
    assert_eq!(stats_bytes(&market, &provider), stats_before);
    assert_eq!(market.data(&market.provider_record), record_before);

    // A stranger registering cannot name this provider's statistics account.
    let stranger = market.stranger.pubkey();
    let mut crossed = register_ix(&stranger);
    crossed.accounts[3] = write(stats_address(&provider));
    assert_eq!(
        fails(market.send_as(Role::Stranger, &[crossed])),
        "InstructionError(0, InvalidSeeds)"
    );
    assert!(market
        .svm
        .get_account(&provider_address(&stranger))
        .is_none());
    assert_eq!(stats_bytes(&market, &provider), stats_before);
    let own = register_ix(&stranger);
    market.send_as(Role::Stranger, &[own]).unwrap();
    assert!(zeroed(&market.stats_of(&stranger), stranger));
    assert_eq!(stats_bytes(&market, &provider), stats_before);
}

#[test]
fn donating_lamports_to_a_stats_address_does_not_block_registration() {
    let mut market = Market::new();
    let late = Keypair::new();
    market.svm.airdrop(&late.pubkey(), 2_000_000_000).unwrap();
    let donate = solana_system_interface::instruction::transfer(
        &market.stranger.pubkey(),
        &stats_address(&late.pubkey()),
        1_000_000,
    );
    market.send_as(Role::Stranger, &[donate]).unwrap();
    let register = register_ix(&late.pubkey());
    send(&mut market.svm, &late, &[], &[register]).unwrap();
    assert!(zeroed(&market.stats_of(&late.pubkey()), late.pubkey()));
}

#[test]
fn settlement_counts_fee_bearing_volume_and_fees() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    market.attest(400);
    market.open(0, 500, 250).unwrap();

    market.settle(0, 399).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units, stats.first_fee_at),
        (399, 9, 100)
    );
    market.clock(200);
    market.settle(0, 700).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units, stats.first_fee_at),
        (700, 17, 100),
        "the first fee time is written once"
    );
    assert_eq!((stats.ban_count, stats.last_ban_at), (0, 0));
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);
    assert_eq!(stats.fee_units, market.balance(market.fee_vault));
}

#[test]
fn fee_free_channel_leaves_stats_untouched() {
    let mut market = Market::with_fee(0);
    let provider = market.provider.pubkey();
    let before = stats_bytes(&market, &provider);
    market.attest(400);
    market.open(0, 500, 0).unwrap();
    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 700);
    assert_eq!(market.balance(market.fee_vault), 0);
    assert_eq!(stats_bytes(&market, &provider), before);
    assert!(zeroed(&market.stats_of(&provider), provider));
}

#[test]
fn fee_snapshot_decides_counting_not_the_current_fee() {
    let mut market = Market::with_fee(0);
    let provider = market.provider.pubkey();
    market.attest(60_000);
    market.open(0, 100_000, 1_000).unwrap();
    let set_fee = market.set_fee_ix(market.admin_vault, 500);
    market.send_as(Role::Admin, &[set_fee]).unwrap();
    market.clock(86_600);
    market.attest(90_000);
    market.open(1, 100_000, 500).unwrap();

    // The channel opened at fee zero still counts nothing, though the fee is now 500.
    market.settle(0, 1_000).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 1_000);
    assert!(zeroed(&market.stats_of(&provider), provider));
    market.settle(1, 1_000).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units, stats.first_fee_at),
        (1_000, 50, 86_600)
    );
}

#[test]
fn provider_paying_itself_pays_exactly_what_it_is_credited() {
    for fee_bps in [1_u16, 250, 1_000] {
        for settled in [1_u64, 3, 399, 700, 1_000] {
            let mut market = Market::with_fee(fee_bps);
            // The provider is also the buyer: it controls both wallets.
            market.buyer = market.provider.insecure_clone();
            market.buyer_tokens = market.provider_tokens;
            let mint_to = token::instruction::mint_to(
                &TOKEN,
                &market.mint,
                &market.provider_tokens,
                &market.deployer.pubkey(),
                &[],
                10_000,
            )
            .unwrap();
            send(&mut market.svm, &market.deployer, &[], &[mint_to]).unwrap();
            let provider = market.provider.pubkey();
            let before = market.balance(market.provider_tokens);

            market.attest(400);
            market.open(0, 500, fee_bps).unwrap();
            market.settle(0, settled).unwrap();
            let paid = market.balance(market.fee_vault);
            let stats = market.stats_of(&provider);
            market.clock(500);
            market.reclaim(0).unwrap();

            let after = market.balance(market.provider_tokens);
            let context = format!("fee {fee_bps} settled {settled}");
            assert_eq!(before - after, paid, "{context}");
            assert_eq!(stats.fee_units, paid, "{context}");
            assert_eq!(stats.fee_bearing_units, settled, "{context}");
            assert_eq!(
                stats.fee_units,
                settled * u64::from(fee_bps) / 10_000,
                "{context}"
            );
            assert_eq!(
                stats.first_fee_at,
                if paid > 0 { 100 } else { 0 },
                "{context}"
            );
        }
    }
}

#[test]
fn third_party_cannot_raise_lower_or_reset_another_providers_stats() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let other = market.register_other().pubkey();
    market.attest(400);
    market.open(0, 500, 250).unwrap();
    let other_before = stats_bytes(&market, &other);

    // A stranger who holds the voucher can settle it, and the counters move by exactly
    // what the voucher allows. The other provider's account is not touched.
    market.settle_as(Role::Stranger, 0, 399).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.fee_bearing_units, stats.fee_units), (399, 9));
    assert_eq!(stats_bytes(&market, &other), other_before);
    let after_first = stats_bytes(&market, &provider);
    // Replaying it fails and changes nothing.
    fails_with(
        market.settle_as(Role::Stranger, 0, 399),
        1,
        E::InvalidCumulative,
    );
    assert_eq!(stats_bytes(&market, &provider), after_first);

    // The other provider's account cannot stand in for this one's.
    let proof = proof(&market.buyer, market.channel(0), 700);
    let mut crossed = market.settle_ix(0, 700);
    crossed.accounts[7] = write(stats_address(&other));
    assert_eq!(
        fails(market.send_as(Role::Stranger, &[proof, crossed])),
        "InstructionError(1, InvalidSeeds)"
    );
    assert_eq!(stats_bytes(&market, &provider), after_first);
    assert_eq!(stats_bytes(&market, &other), other_before);

    // Nobody but the guardian or the admin can ban.
    for role in [
        Role::Stranger,
        Role::Provider,
        Role::Buyer,
        Role::Verifier,
        Role::Curator,
    ] {
        let ban = market.ban_ix(market.key(role), provider, true);
        fails_with(market.send_cpi_as(role, &[ban]), 0, E::Unauthorized);
    }
    assert_eq!(stats_bytes(&market, &provider), after_first);
    assert_eq!(stats_bytes(&market, &other), other_before);
}

#[test]
fn settle_with_a_missing_or_wrong_stats_account_fails_without_effect_and_the_correct_transaction_still_works(
) {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let other = market.register_other().pubkey();
    market.attest(400);
    market.open(0, 500, 250).unwrap();
    market.settle(0, 399).unwrap();

    let snapshot = |m: &Market| {
        (
            m.data(&m.channel(0)),
            m.balance(m.vault(0)),
            m.balance(m.provider_tokens),
            m.balance(m.fee_vault),
            m.data(&stats_address(&provider)),
            m.data(&stats_address(&other)),
        )
    };
    let before = snapshot(&market);
    type Edit = Box<dyn Fn(&mut Vec<AccountMeta>)>;
    let variants: Vec<(&str, Edit)> = vec![
        (
            "missing",
            Box::new(|accounts| {
                accounts.pop();
            }),
        ),
        (
            "another provider's",
            Box::new(move |accounts| accounts[7] = write(stats_address(&other))),
        ),
        (
            "the config account",
            Box::new(|accounts| accounts[7] = write(pda(&[b"config"]))),
        ),
        (
            "read-only",
            Box::new(move |accounts| accounts[7] = read(stats_address(&provider))),
        ),
        (
            "a wallet",
            Box::new(move |accounts| accounts[7] = write(provider)),
        ),
        (
            "the channel",
            Box::new(|accounts| accounts[7] = write(accounts[0].pubkey)),
        ),
    ];
    for (name, change) in &variants {
        let proof = proof(&market.buyer, market.channel(0), 700);
        let mut settle = market.settle_ix(0, 700);
        change(&mut settle.accounts);
        market
            .send_as(Role::Provider, &[proof, settle])
            .unwrap_err();
        assert_eq!(snapshot(&market), before, "{name}");
    }

    // The earned payment was never at risk: the correct transaction goes through.
    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);
    let stats = market.stats_of(&provider);
    assert_eq!((stats.fee_bearing_units, stats.fee_units), (700, 17));
    assert_eq!(market.data(&stats_address(&other)), before.5);
}

#[test]
fn donating_lamports_to_the_stats_account_does_not_block_settlement_or_ban() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    market.attest(400);
    market.open(0, 500, 250).unwrap();
    let donate = solana_system_interface::instruction::transfer(
        &market.stranger.pubkey(),
        &market.provider_stats,
        1_000_000_000,
    );
    market.send_as(Role::Stranger, &[donate]).unwrap();
    market.settle(0, 700).unwrap();
    market.ban(Role::Guardian, true).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units, stats.ban_count),
        (700, 17, 1)
    );
    assert!(market.record_of(&provider).banned);
}

#[test]
fn counters_at_maximum_saturate_and_settlement_and_ban_still_succeed() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    market.attest(400);
    market.open(0, 500, 250).unwrap();
    market.poke(
        market.provider_stats,
        STATS_FEE_BEARING_UNITS,
        &(u64::MAX - 5).to_le_bytes(),
    );
    market.poke(
        market.provider_stats,
        STATS_FEE_UNITS,
        &(u64::MAX - 1).to_le_bytes(),
    );
    market.poke(
        market.provider_stats,
        STATS_BAN_COUNT,
        &u32::MAX.to_le_bytes(),
    );

    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);
    let stats = market.stats_of(&provider);
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units),
        (u64::MAX, u64::MAX)
    );
    assert_eq!((stats.first_fee_at, stats.ban_count), (100, u32::MAX));

    market.clock(150);
    market.ban(Role::Guardian, true).unwrap();
    assert!(market.record_of(&provider).banned);
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (u32::MAX, 150));
    assert_eq!(
        (stats.fee_bearing_units, stats.fee_units),
        (u64::MAX, u64::MAX)
    );
}

#[test]
fn ban_counts_each_transition_once_and_unban_never_lowers() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let other = market.register_other().pubkey();
    let other_before = stats_bytes(&market, &other);

    market.clock(150);
    market.ban(Role::Guardian, true).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (1, 150));
    assert!(market.record_of(&provider).banned);

    // Banning a banned provider counts nothing, whoever does it.
    market.clock(160);
    market.ban(Role::Guardian, true).unwrap();
    market.ban(Role::Admin, true).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (1, 150));

    // Only the admin lifts a ban, and lifting it never lowers the count.
    fails_with(market.ban(Role::Guardian, false), 0, E::Unauthorized);
    assert!(market.record_of(&provider).banned);
    market.ban(Role::Admin, false).unwrap();
    assert!(!market.record_of(&provider).banned);
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (1, 150));

    // The next transition counts, and the admin's ban counts as well.
    market.clock(300);
    market.ban(Role::Guardian, true).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (2, 300));
    market.ban(Role::Admin, false).unwrap();
    market.clock(400);
    market.ban(Role::Admin, true).unwrap();
    let stats = market.stats_of(&provider);
    assert_eq!((stats.ban_count, stats.last_ban_at), (3, 400));
    market.ban(Role::Admin, false).unwrap();

    // Nobody else can ban.
    let before = stats_bytes(&market, &provider);
    for role in [
        Role::Provider,
        Role::Buyer,
        Role::Stranger,
        Role::Verifier,
        Role::Curator,
    ] {
        fails_with(market.ban(role, true), 0, E::Unauthorized);
    }
    assert_eq!(stats_bytes(&market, &provider), before);
    assert!(!market.record_of(&provider).banned);

    // A wrong statistics account fails the ban without effect.
    let record_before = market.data(&market.provider_record);
    for wrong in [
        stats_address(&other),
        market.config,
        market.provider_record,
        provider,
    ] {
        let mut ban = market.ban_ix(market.guardian_vault, provider, true);
        ban.accounts[3] = write(wrong);
        market.send_as(Role::Guardian, &[ban]).unwrap_err();
        assert_eq!(market.data(&market.provider_record), record_before);
        assert_eq!(stats_bytes(&market, &provider), before);
    }
    assert_eq!(stats_bytes(&market, &other), other_before);
    market.ban(Role::Guardian, true).unwrap();
    assert_eq!(market.stats_of(&provider).ban_count, 4);
}

#[test]
fn compute_units_of_settle_and_of_an_open_with_two_guards() {
    // `old_interface` drops the statistics account, which the unmodified program does not take.
    let settle_units = |market: &mut Market, old_interface: bool| {
        market.attest(400);
        market.open(0, 500, 250).unwrap();
        let proof = proof(&market.buyer, market.channel(0), 700);
        let mut settle = market.settle_ix(0, 700);
        if old_interface {
            settle.accounts.pop();
        }
        market
            .send_as(Role::Provider, &[proof, settle])
            .unwrap()
            .compute_units_consumed
    };
    let artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy/inference_marketplace.so");
    let before_artifact = std::env::var("MARKETPLACE_BEFORE_SO").ok();
    // Each PDA derivation costs more for some keys, so measure over 16 fixed key sets.
    let (mut after, mut before) = (vec![], vec![]);
    for seed in 0..16 {
        after.push(settle_units(
            &mut Market::with_keys(250, &artifact, seed),
            false,
        ));
        if let Some(path) = &before_artifact {
            before.push(settle_units(&mut Market::with_keys(250, path, seed), true));
        }
    }
    let summary = |name: &str, units: &[u64]| {
        let mean = units.iter().sum::<u64>() / units.len() as u64;
        println!(
            "{name}: key set 0 = {}, min {}, mean {mean}, max {}",
            units[0],
            units.iter().min().unwrap(),
            units.iter().max().unwrap()
        );
    };
    summary("settle compute units, after", &after);
    if before.is_empty() {
        println!("settle compute units, before: not measured (set MARKETPLACE_BEFORE_SO)");
    } else {
        summary("settle compute units, before", &before);
        let deltas: Vec<u64> = after.iter().zip(&before).map(|(a, b)| a - b).collect();
        println!(
            "settle compute units, after minus before: key set 0 = {}, min {}, max {}",
            deltas[0],
            deltas.iter().min().unwrap(),
            deltas.iter().max().unwrap()
        );
    }

    let guarded_open = |seed: u8| {
        let mut market = Market::with_keys(250, &artifact, seed);
        market.attest(400);
        market.define("soc2");
        market.define("hipaa");
        market.appoint_curator();
        market.grant(0, 10_000).unwrap();
        market.grant(1, 10_000).unwrap();
        let provider = market.provider.pubkey();
        let plain = market.open_ix(0, 500, 250);
        let plain_units = market
            .send_as(Role::Buyer, &[plain])
            .unwrap()
            .compute_units_consumed;
        let guards = [
            market.require_label_ix(provider, 0),
            market.require_label_ix(provider, 1),
        ];
        let guards_units = market
            .send_as(Role::Buyer, &guards)
            .unwrap()
            .compute_units_consumed;
        let guarded = [
            guards[0].clone(),
            guards[1].clone(),
            market.open_ix(1, 500, 250),
        ];
        let guarded_units = market
            .send_as(Role::Buyer, &guarded)
            .unwrap()
            .compute_units_consumed;
        (plain_units, guards_units, guarded_units)
    };
    let opens: Vec<(u64, u64, u64)> = (0..16).map(guarded_open).collect();
    let plain: Vec<u64> = opens.iter().map(|open| open.0).collect();
    let guards: Vec<u64> = opens.iter().map(|open| open.1).collect();
    let guarded: Vec<u64> = opens.iter().map(|open| open.2).collect();
    summary("open compute units, no guard (sequence 0)", &plain);
    summary("two require_label guards alone, compute units", &guards);
    summary(
        "open compute units, behind two require_label guards (sequence 1)",
        &guarded,
    );
    assert!(after.iter().chain(&guarded).all(|units| *units < 100_000));
}
