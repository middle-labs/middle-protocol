mod common;

use common::*;
use inference_marketplace::ID;
use solana_signer::Signer;
use untethered_protocol::chain_types::{
    config_pda, decode_anchor_account, governance_pda, label_pda, provider_pda, stats_pda,
    trust_pda, Channel as ProtoChannel, Config as ProtoConfig,
    GovernanceQueue as ProtoGovernanceQueue, LabelDef as ProtoLabelDef, Provider as ProtoProvider,
    ProviderStats as ProtoProviderStats, ProviderTrust as ProtoProviderTrust,
};

#[test]
fn anchor_accounts_match_untethered_protocol_borsh_layouts() {
    let mut market = Market::new();
    market.attest(10_000);
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 20_000).unwrap();
    let set_cb = market.set_circuit_breaker_ix(market.admin_vault, 5_000, 10_000, 3_600);
    market.send_as(Role::Admin, &[set_cb]).unwrap();
    let propose_admin = market.propose_admin_ix(market.admin_vault, market.alt_vault);
    market.send_as(Role::Admin, &[propose_admin]).unwrap();
    let propose_treasury = market.propose_treasury_ix(market.admin_vault, market.alt_vault_2);
    market.send_as(Role::Admin, &[propose_treasury]).unwrap();
    market.open(0, 5_000, 250).unwrap();
    market.settle(0, 400).unwrap();

    let prog_bytes: [u8; 32] = *ID.as_array();
    let provider_key = market.provider.pubkey();
    let provider_bytes: [u8; 32] = *provider_key.as_array();

    // PDA parity between Anchor and untethered-protocol.
    assert_eq!(config_pda(&prog_bytes), *market.config.as_array());
    assert_eq!(governance_pda(&prog_bytes), *market.governance.as_array());
    assert_eq!(
        provider_pda(&prog_bytes, &provider_bytes),
        *market.provider_record.as_array()
    );
    assert_eq!(
        stats_pda(&prog_bytes, &provider_bytes),
        *market.provider_stats.as_array()
    );
    assert_eq!(
        trust_pda(&prog_bytes, &provider_bytes),
        *trust_address(&provider_key).as_array()
    );
    assert_eq!(
        label_pda(&prog_bytes, "soc2").unwrap(),
        *label_address(&padded(b"soc2")).as_array()
    );

    // Bit-for-bit Borsh decoding parity for every on-chain account type.
    let cfg: ProtoConfig =
        decode_anchor_account("Config", &market.data(&market.config).unwrap()).unwrap();
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.admin, *market.admin_vault.as_array());
    assert_eq!(cfg.guardian, *market.guardian_vault.as_array());
    assert_eq!(cfg.verifier, *market.verifier.pubkey().as_array());
    assert_eq!(cfg.treasury, *market.treasury_vault.as_array());
    assert_eq!(cfg.curator, *market.curator_vault.as_array());
    assert_eq!(cfg.max_channel_deposit, 5_000);
    assert_eq!(cfg.window_inflow_cap, 10_000);
    assert_eq!(cfg.window_duration_secs, 3_600);
    assert_eq!(cfg.window_inflow_used, 1_000);
    assert!(!cfg.pq_guard_enabled);
    assert_eq!(cfg._reserved, [0; 15]);

    let gov: ProtoGovernanceQueue =
        decode_anchor_account("GovernanceQueue", &market.data(&market.governance).unwrap())
            .unwrap();
    assert_eq!(gov.version, 1);
    assert_eq!(gov.pending_admin, *market.alt_vault.as_array());
    assert_eq!(gov.admin_activates_at, 100 + ADMIN_DELAY);
    assert_eq!(gov.admin_expires_at, 100 + ADMIN_DELAY + ADMIN_WINDOW);
    assert_eq!(gov.pending_treasury, *market.alt_vault_2.as_array());
    assert_eq!(gov.treasury_activates_at, 100 + TREASURY_DELAY);
    assert_eq!(gov.chain_genesis, CHAIN_GENESIS);
    assert_eq!(gov._reserved, [0; 32]);

    let prov: ProtoProvider =
        decode_anchor_account("Provider", &market.data(&market.provider_record).unwrap()).unwrap();
    assert_eq!(prov.provider, provider_bytes);
    assert_eq!(prov.manifest_hash, MANIFEST);
    assert_eq!(prov._reserved, [0; 16]);

    let stats: ProtoProviderStats = decode_anchor_account(
        "ProviderStats",
        &market.data(&market.provider_stats).unwrap(),
    )
    .unwrap();
    assert_eq!(stats.provider, provider_bytes);
    assert_eq!(stats.fee_bearing_units, 400);
    assert_eq!(stats.fee_units, 10);
    assert_eq!(stats._reserved, [0; 32]);

    let trust: ProtoProviderTrust = decode_anchor_account(
        "ProviderTrust",
        &market.data(&trust_address(&provider_key)).unwrap(),
    )
    .unwrap();
    assert_eq!(trust.provider, provider_bytes);
    assert_eq!(trust.grants[0].label, 0);
    assert_eq!(trust.grants[0].expires_at, 20_000);

    let label: ProtoLabelDef = decode_anchor_account(
        "LabelDef",
        &market.data(&label_address(&padded(b"soc2"))).unwrap(),
    )
    .unwrap();
    assert_eq!(label.id, 0);
    assert_eq!(&label.name[..4], b"soc2");

    let ch: ProtoChannel =
        decode_anchor_account("Channel", &market.data(&market.channel(0)).unwrap()).unwrap();
    assert_eq!(ch.buyer, *market.buyer.pubkey().as_array());
    assert_eq!(ch.provider, provider_bytes);
    assert_eq!(ch.deposit, 1_000);
    assert_eq!(ch.settled, 400);
}

#[test]
fn in_place_program_upgrade_preserves_open_channels_governance_and_fees() {
    let current = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy/inference_marketplace.so");
    let baseline = std::env::var("MARKETPLACE_BASELINE_SO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| current.clone());

    let mut market = Market::with_program(250, &baseline);
    market.attest(80_000);
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 50_000).unwrap();
    market.open(0, 10_000, 250).unwrap();
    market.settle(0, 399).unwrap();

    // Queue a pending admin proposal prior to upgrade.
    let propose = market.propose_admin_ix(market.admin_vault, market.alt_vault);
    market.send_as(Role::Admin, &[propose]).unwrap();

    // Simulate BPF Loader v3 upgrade: replace program binary in-place without touching state PDAs.
    market
        .svm
        .add_program_from_file(ID, &current)
        .expect("load upgraded SBF");

    // Existing open channel settles remaining voucher and reclaims dust cleanly after upgrade.
    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);

    // Fee vault sweeps cleanly to the off-curve treasury PDA after upgrade.
    let sweep = market.withdraw_fees_ix(market.treasury_tokens);
    market.send_as(Role::Stranger, &[sweep]).unwrap();
    assert_eq!(market.balance(market.treasury_tokens), 17);
    assert_eq!(market.balance(market.fee_vault), 0);

    // Channel reclaims cleanly at expiry.
    market.clock(10_000);
    market.reclaim(0).unwrap();
    assert_eq!(market.balance(market.buyer_tokens), 9_300);

    // Pending admin proposal queued before upgrade completes cleanly once 48h timelock elapses.
    market.clock(100 + ADMIN_DELAY);
    let accept = market.accept_admin_ix(market.alt_vault);
    market.send_as(Role::AltVault, &[accept]).unwrap();
    assert_eq!(market.config_state().admin, market.alt_vault);
}
