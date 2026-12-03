mod common;

use anchor_spl::token::spl_token as token;
use common::*;
use solana_signer::Signer;

#[test]
fn stablecoin_channel_settles_cumulative_vouchers_and_refunds_dust() {
    let mut market = Market::new();
    market.open(0, 500, 250).unwrap_err(); // Self-listing alone gives no admission.
    market.attest(400);
    market.open(0, 500, 249).unwrap_err();
    market.open(0, 500, 250).unwrap();
    assert_eq!(market.balance(market.vault(0)), 1_000);
    market.reclaim(0).unwrap_err();

    let unsigned = market.settle_ix(0, 399);
    send(&mut market.svm, &market.provider, &[], &[unsigned]).unwrap_err();
    market.settle(0, 399).unwrap();
    market.settle(0, 399).unwrap_err();
    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);
    assert_eq!(market.balance(market.vault(0)), 300);

    let donate = token::instruction::transfer_checked(
        &TOKEN,
        &market.buyer_tokens,
        &market.mint,
        &market.vault(0),
        &market.buyer.pubkey(),
        &[],
        11,
        6,
    )
    .unwrap();
    send(&mut market.svm, &market.buyer, &[], &[donate]).unwrap();
    market.clock(500);
    market.settle(0, 800).unwrap_err();
    market.reclaim(0).unwrap();
    assert_eq!(market.balance(market.buyer_tokens), 9_300);
    assert!(market.svm.get_account(&market.channel(0)).is_none());
    assert!(market.svm.get_account(&market.vault(0)).is_none());
    market.attest(800);
    market.open(0, 850, 250).unwrap_err(); // A closed sequence stays spent.
    market.open(1, 850, 250).unwrap();
}

#[test]
fn emergency_roles_stop_new_exposure_while_fee_changes_are_delayed() {
    let mut market = Market::new();
    market.attest(60_000);
    let set_fee = market.set_fee_ix(market.admin_vault, 500);
    market.send_as(Role::Admin, &[set_fee]).unwrap();
    market.open(0, 100_000, 250).unwrap();

    let pause = market.set_paused_ix(market.guardian_vault, true);
    market.send_as(Role::Guardian, &[pause]).unwrap();
    let guardian_resume = market.set_paused_ix(market.guardian_vault, false);
    market
        .send_as(Role::Guardian, &[guardian_resume])
        .unwrap_err();
    market.open(1, 100_000, 250).unwrap_err();
    market.settle(0, 500).unwrap();
    let admin_resume = market.set_paused_ix(market.admin_vault, false);
    market.send_as(Role::Admin, &[admin_resume]).unwrap();

    market.ban(Role::Guardian, true).unwrap();
    market.open(1, 100_000, 250).unwrap_err();
    market.settle(0, 800).unwrap();
    market.ban(Role::Admin, false).unwrap();
    market.open(1, 100_000, 250).unwrap_err();
    market.clock(86_500);
    market.attest(90_000);
    market.open(1, 100_000, 250).unwrap_err();
    market.open(1, 100_000, 500).unwrap();
    market.settle(0, 1_000).unwrap(); // Open channels keep their original fee.
    market.reclaim(0).unwrap();
    market.settle(1, 1_000).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 1_925);
    assert_eq!(market.balance(market.fee_vault), 75);
}

#[test]
fn cross_cluster_replay_is_rejected_by_chain_genesis_and_migration_is_write_once() {
    use inference_marketplace::{instruction, MarketplaceError};

    let genesis_a = [0xAAu8; 32];
    let genesis_b = [0xBBu8; 32];

    // Two independent clusters with the EXACT same program ID, buyer, sequence 0, channel PDA, and channel_id.
    let mut cluster_a = Market::with_fee_and_genesis(250, genesis_a);
    let mut cluster_b = Market::with_fee_and_genesis(250, genesis_b);
    assert_eq!(cluster_a.channel(0), cluster_b.channel(0));
    assert_eq!(cluster_a.buyer.pubkey(), cluster_b.buyer.pubkey());

    cluster_a.attest(500);
    cluster_b.attest(500);
    cluster_a.open(0, 500, 250).unwrap();
    cluster_b.open(0, 500, 250).unwrap();

    // Sign ONE voucher for Cluster A and settle on A.
    let proof_a = proof_for_genesis(&cluster_a.buyer, &genesis_a, cluster_a.channel(0), 399);
    let settle_a = cluster_a.settle_ix(0, 399);
    send(
        &mut cluster_a.svm,
        &cluster_a.provider,
        &[],
        &[proof_a.clone(), settle_a],
    )
    .unwrap();
    assert_eq!(cluster_a.balance(cluster_a.provider_tokens), 390);
    assert_eq!(cluster_a.balance(cluster_a.vault(0)), 601);

    // Replaying the exact same proof bytes on Cluster B MUST fail closed with InvalidVoucher.
    let settle_b = cluster_b.settle_ix(0, 399);
    fails_with(
        send(
            &mut cluster_b.svm,
            &cluster_b.provider,
            &[],
            &[proof_a, settle_b],
        ),
        1,
        MarketplaceError::InvalidVoucher,
    );
    assert_eq!(cluster_b.balance(cluster_b.provider_tokens), 0);
    assert_eq!(cluster_b.balance(cluster_b.vault(0)), 1_000);

    // Calling set_chain_genesis on an already-pinned cluster MUST fail (immutable once set).
    let overwrite_ix = ix(
        instruction::SetChainGenesis {
            chain_genesis: genesis_b,
        },
        vec![
            write(cluster_a.config),
            write(cluster_a.governance),
            signer(cluster_a.admin_vault, false),
            read(INSTRUCTIONS),
        ],
    );
    fails_with(
        cluster_a.send_as(Role::Admin, &[overwrite_ix]),
        0,
        MarketplaceError::InvalidValue,
    );

    // Simulate an upgraded legacy deployment with zeroed GovernanceQueue.chain_genesis:
    // settlement MUST fail closed until admin sets chain_genesis once via CPI.
    let zero_offset = 8 + 1 + 32 + 8 + 8 + 32 + 8; // offset of chain_genesis in GovernanceQueue
    cluster_b.poke(cluster_b.governance, zero_offset, &[0u8; 32]);
    let zero_proof = proof_for_genesis(&cluster_b.buyer, &[0u8; 32], cluster_b.channel(0), 399);
    let settle_b_zero = cluster_b.settle_ix(0, 399);
    fails_with(
        send(
            &mut cluster_b.svm,
            &cluster_b.provider,
            &[],
            &[zero_proof, settle_b_zero],
        ),
        1,
        MarketplaceError::InvalidVoucher,
    );

    // Admin sets chain_genesis once via CPI -> succeeds and unlocks V2 settlement on Cluster B.
    let migrate_ix = ix(
        instruction::SetChainGenesis {
            chain_genesis: genesis_b,
        },
        vec![
            write(cluster_b.config),
            write(cluster_b.governance),
            signer(cluster_b.admin_vault, false),
            read(INSTRUCTIONS),
        ],
    );
    cluster_b.send_as(Role::Admin, &[migrate_ix]).unwrap();
    assert_eq!(cluster_b.governance_state().chain_genesis, genesis_b);
    cluster_b.settle(0, 399).unwrap();
    assert_eq!(cluster_b.balance(cluster_b.provider_tokens), 390);
}
