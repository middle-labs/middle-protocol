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
