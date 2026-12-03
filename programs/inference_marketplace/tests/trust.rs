mod common;

use anchor_lang::prelude::Address;
use common::*;
use inference_marketplace::{instruction, Grant, MarketplaceError as E};
use solana_signer::Signer;

const ROLES: [Role; 6] = [
    Role::Admin,
    Role::Guardian,
    Role::Verifier,
    Role::Provider,
    Role::Buyer,
    Role::Stranger,
];

fn empty(grant: &Grant) -> bool {
    (
        grant.label,
        grant.expires_at,
        grant.evidence_hash,
        grant.granted_at,
        grant.epoch,
    ) == (0, 0, [0; 32], 0, 0)
        && grant.granted_by == Address::default()
}

#[allow(clippy::result_large_err)]
fn guard(market: &mut Market, label: u8) -> litesvm::types::TransactionResult {
    let guard = market.require_label_ix(market.provider.pubkey(), label);
    market.send_as(Role::Buyer, &[guard])
}

fn label_name(index: usize) -> String {
    format!("l{index}")
}

#[test]
fn curator_grant_lets_a_label_requiring_buyer_open_a_channel() {
    let mut market = Market::new();
    market.attest(400);
    market.define("soc2");
    market.define("hipaa");
    market.appoint_curator();
    let provider = market.provider.pubkey();
    let config = market.config_state();
    assert_eq!(config.curator, market.curator_vault);
    assert_eq!((config.curator_epoch, config.label_count), (1, 2));
    // Off-curve vaults hold zero lamports; rent was paid by the decoupled executor payer.
    assert_eq!(market.svm.get_balance(&market.admin_vault), None);
    assert_eq!(market.svm.get_balance(&market.curator_vault), None);

    // No trust record yet: the guard fails, and so does the whole transaction.
    let guarded = [
        market.require_label_ix(provider, 0),
        market.open_ix(0, 500, 250),
    ];
    assert_eq!(
        fails(market.send_as(Role::Buyer, &guarded)),
        "InstructionError(0, UninitializedAccount)"
    );
    assert!(market.svm.get_account(&market.channel(0)).is_none());
    assert_eq!(market.balance(market.buyer_tokens), 10_000);

    market.grant(0, 10_000).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(trust.provider, provider);
    let grant = trust.grants[0];
    assert_eq!(
        (
            grant.label,
            grant.expires_at,
            grant.evidence_hash,
            grant.granted_at,
            grant.epoch
        ),
        (0, 10_000, EVIDENCE, 100, 1)
    );
    assert_eq!(grant.granted_by, market.curator_vault);
    assert!(trust.grants[1..].iter().all(empty));

    // A label the provider does not hold still refuses the open.
    let wrong_label = [
        market.require_label_ix(provider, 1),
        market.open_ix(0, 500, 250),
    ];
    fails_with(
        market.send_as(Role::Buyer, &wrong_label),
        0,
        E::LabelRequired,
    );
    assert!(market.svm.get_account(&market.channel(0)).is_none());
    assert_eq!(market.balance(market.buyer_tokens), 10_000);

    let trust_before = market.data(&trust_address(&provider));
    let guarded = [
        market.require_label_ix(provider, 0),
        market.open_ix(0, 500, 250),
    ];
    market.send_as(Role::Buyer, &guarded).unwrap();
    assert_eq!(market.balance(market.vault(0)), 1_000);
    assert_eq!(market.balance(market.buyer_tokens), 9_000);
    assert_eq!(market.data(&trust_address(&provider)), trust_before);
}

#[test]
fn provider_cannot_write_its_own_label_or_information() {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    let provider = market.provider.pubkey();

    let own_label = market.set_label_ix(provider, provider, provider, 0, 10_000, EVIDENCE);
    fails_with(
        market.send_cpi_as(Role::Provider, &[own_label]),
        0,
        E::Unauthorized,
    );
    let own_info = market.set_info_ix(
        provider,
        provider,
        provider,
        b"Me",
        *b"US",
        b"",
        b"trust me",
    );
    fails_with(
        market.send_cpi_as(Role::Provider, &[own_info]),
        0,
        E::Unauthorized,
    );
    let appoint_self = market.set_curator_ix(provider, market.alt_vault, false);
    fails_with(
        market.send_cpi_as(Role::Provider, &[appoint_self]),
        0,
        E::Unauthorized,
    );
    assert!(
        market.trust_of(&provider).is_none(),
        "the failed init left nothing behind"
    );
    assert_eq!(market.config_state().curator, market.curator_vault);

    market.grant(0, 10_000).unwrap();
    let before = market.data(&trust_address(&provider));
    let own_label = market.set_label_ix(provider, provider, provider, 0, 20_000, [9; 32]);
    fails_with(
        market.send_cpi_as(Role::Provider, &[own_label]),
        0,
        E::Unauthorized,
    );
    let own_clear = market.clear_label_ix(provider, provider, 0);
    fails_with(
        market.send_cpi_as(Role::Provider, &[own_clear]),
        0,
        E::Unauthorized,
    );
    let own_info = market.set_info_ix(
        provider,
        provider,
        provider,
        b"Me",
        *b"US",
        b"",
        b"trust me",
    );
    fails_with(
        market.send_cpi_as(Role::Provider, &[own_info]),
        0,
        E::Unauthorized,
    );
    assert_eq!(market.data(&trust_address(&provider)), before);
}

#[test]
fn only_the_curator_writes_labels_and_only_the_admin_defines_them() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let curator = market.curator_vault;
    let payer = market.deployer.pubkey();
    let ix_set = |m: &Market, role: Role| {
        m.set_label_ix(
            m.key(role),
            m.payer_for(role),
            provider,
            0,
            10_000,
            EVIDENCE,
        )
    };

    // Nobody can define a label except the admin.
    for role in [
        Role::Guardian,
        Role::Verifier,
        Role::Provider,
        Role::Buyer,
        Role::Stranger,
        Role::Curator,
    ] {
        let define = market.define_label_ix(
            market.key(role),
            market.payer_for(role),
            padded(b"soc2"),
            padded(b"SOC 2"),
        );
        fails_with(market.send_cpi_as(role, &[define]), 0, E::Unauthorized);
    }
    assert_eq!(market.config_state().label_count, 0);
    market.define("soc2");

    // With no curator appointed, nobody can write.
    for role in ROLES {
        let set = ix_set(&market, role);
        fails_with(market.send_cpi_as(role, &[set]), 0, E::Unauthorized);
        let info = market.set_info_ix(
            market.key(role),
            market.payer_for(role),
            provider,
            b"X",
            [0, 0],
            b"",
            b"",
        );
        fails_with(market.send_cpi_as(role, &[info]), 0, E::Unauthorized);
    }
    assert!(market.trust_of(&provider).is_none());

    // Only the admin appoints, and only an off-curve PDA distinct from every other role.
    for role in [
        Role::Guardian,
        Role::Verifier,
        Role::Provider,
        Role::Buyer,
        Role::Stranger,
        Role::Curator,
    ] {
        let appoint = market.set_curator_ix(market.key(role), curator, false);
        fails_with(market.send_cpi_as(role, &[appoint]), 0, E::Unauthorized);
    }
    for role in [Role::Admin, Role::Guardian] {
        let collide = market.set_curator_ix(market.admin_vault, market.key(role), false);
        fails_with(market.send_as(Role::Admin, &[collide]), 0, E::InvalidValue);
    }
    // On-curve EOA (like verifier) fails MultisigRequired.
    let eoa_curator = market.set_curator_ix(market.admin_vault, market.verifier.pubkey(), false);
    fails_with(
        market.send_as(Role::Admin, &[eoa_curator]),
        0,
        E::MultisigRequired,
    );
    assert_eq!(market.config_state().curator, Address::default());
    market.appoint_curator();

    // Once appointed, only the curator writes, and the curator defines nothing.
    for role in ROLES {
        let set = ix_set(&market, role);
        fails_with(market.send_cpi_as(role, &[set]), 0, E::Unauthorized);
        let info = market.set_info_ix(
            market.key(role),
            market.payer_for(role),
            provider,
            b"X",
            [0, 0],
            b"",
            b"",
        );
        fails_with(market.send_cpi_as(role, &[info]), 0, E::Unauthorized);
    }
    assert!(market.trust_of(&provider).is_none());
    let define = market.define_label_ix(curator, payer, padded(b"hipaa"), padded(b"HIPAA"));
    fails_with(market.send_as(Role::Curator, &[define]), 0, E::Unauthorized);

    market.grant(0, 10_000).unwrap();
    let before = market.data(&trust_address(&provider));
    for role in ROLES {
        let clear = market.clear_label_ix(market.key(role), provider, 0);
        fails_with(market.send_cpi_as(role, &[clear]), 0, E::Unauthorized);
    }
    assert_eq!(market.data(&trust_address(&provider)), before);
    let info = market.set_info_ix(curator, payer, provider, b"Acme", *b"US", b"", b"");
    market.send_as(Role::Curator, &[info]).unwrap();
    let clear = market.clear_label_ix(curator, provider, 0);
    market.send_as(Role::Curator, &[clear]).unwrap();
}

#[test]
fn expired_label_fails_the_guard_exactly_at_expiry_and_renewal_restores_it() {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 1_000).unwrap();
    let provider = market.provider.pubkey();

    market.clock(999);
    guard(&mut market, 0).unwrap();
    market.clock(1_000);
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
    market.clock(5_000);
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);

    // Renewal overwrites the same slot.
    market.grant(0, 6_000).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(
        (trust.grants[0].expires_at, trust.grants[0].granted_at),
        (6_000, 5_000)
    );
    assert!(trust.grants[1..].iter().all(empty));
    market.clock(5_999);
    guard(&mut market, 0).unwrap();
    market.clock(6_000);
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
}

#[test]
fn label_on_another_providers_trust_record_is_rejected() {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    let other = market.register_other().pubkey();
    let provider = market.provider.pubkey();
    let payer = market.deployer.pubkey();
    market.grant(0, 10_000).unwrap();
    let before = market.data(&trust_address(&provider));
    let seeds_error = "InstructionError(0, InvalidSeeds)";

    // The other provider's record paired with this provider's trust record.
    let crossed = ix(
        instruction::RequireLabel { label: 0 },
        vec![
            read(market.config),
            read(provider_address(&other)),
            read(trust_address(&provider)),
        ],
    );
    assert_eq!(fails(market.send_as(Role::Buyer, &[crossed])), seeds_error);
    // The other provider holds nothing.
    let own = market.require_label_ix(other, 0);
    assert_eq!(
        fails(market.send_as(Role::Buyer, &[own])),
        "InstructionError(0, UninitializedAccount)"
    );

    // The curator's writes for the other provider cannot land on this provider's record.
    let crossed_set = ix(
        instruction::SetLabel {
            label: 0,
            expires_at: 20_000,
            evidence_hash: [8; 32],
        },
        vec![
            read(market.config),
            signer(market.curator_vault, false),
            signer(payer, true),
            read(provider_address(&other)),
            write(trust_address(&provider)),
            read(INSTRUCTIONS),
            read(SYSTEM),
        ],
    );
    assert_eq!(
        fails(market.send_as(Role::Curator, &[crossed_set])),
        seeds_error
    );
    let crossed_info = ix(
        instruction::SetProviderInfo {
            operator: padded(b"Acme"),
            jurisdiction: *b"US",
            website: padded(b""),
            note: padded(b""),
        },
        vec![
            read(market.config),
            signer(market.curator_vault, false),
            signer(payer, true),
            read(provider_address(&other)),
            write(trust_address(&provider)),
            read(INSTRUCTIONS),
            read(SYSTEM),
        ],
    );
    assert_eq!(
        fails(market.send_as(Role::Curator, &[crossed_info])),
        seeds_error
    );
    assert_eq!(market.data(&trust_address(&provider)), before);
    assert!(market.trust_of(&other).is_none());

    // A write for the other provider creates its own record and leaves this one alone.
    let set = market.set_label_ix(market.curator_vault, payer, other, 0, 20_000, [8; 32]);
    market.send_as(Role::Curator, &[set]).unwrap();
    assert_eq!(market.trust_of(&other).unwrap().provider, other);
    assert_eq!(market.data(&trust_address(&provider)), before);
}

#[test]
fn cleared_label_stops_new_channels_but_open_channels_still_settle_and_reclaim() {
    let mut market = Market::new();
    market.attest(400);
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 10_000).unwrap();
    let provider = market.provider.pubkey();
    let guarded = |m: &Market, sequence: u64| {
        [
            m.require_label_ix(provider, 0),
            m.open_ix(sequence, 500, 250),
        ]
    };
    let first = guarded(&market, 0);
    market.send_as(Role::Buyer, &first).unwrap();

    let clear = market.clear_label_ix(market.curator_vault, provider, 0);
    market.send_as(Role::Curator, &[clear]).unwrap();
    assert!(market.trust_of(&provider).unwrap().grants.iter().all(empty));
    let second = guarded(&market, 1);
    fails_with(market.send_as(Role::Buyer, &second), 0, E::LabelRequired);
    assert!(market.svm.get_account(&market.channel(1)).is_none());
    let again = market.clear_label_ix(market.curator_vault, provider, 0);
    fails_with(
        market.send_as(Role::Curator, &[again]),
        0,
        E::LabelNotGranted,
    );

    // The open channel keeps working: the label never touched it.
    market.settle(0, 399).unwrap();
    market.settle(0, 700).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 683);
    assert_eq!(market.balance(market.fee_vault), 17);
    market.clock(500);
    market.reclaim(0).unwrap();
    assert_eq!(market.balance(market.buyer_tokens), 9_300);
    assert!(market.svm.get_account(&market.channel(0)).is_none());
}

#[test]
fn guardian_can_clear_the_curator_but_not_appoint_one_and_labels_return_when_reappointed_without_void(
) {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 10_000).unwrap();
    guard(&mut market, 0).unwrap();
    let provider = market.provider.pubkey();
    let curator = market.curator_vault;
    let guardian = market.guardian_vault;
    let payer = market.deployer.pubkey();
    let trust_before = market.data(&trust_address(&provider));

    // The guardian cannot appoint, and cannot void.
    let appoint = market.set_curator_ix(guardian, market.alt_vault, false);
    fails_with(
        market.send_as(Role::Guardian, &[appoint]),
        0,
        E::Unauthorized,
    );
    let void = market.set_curator_ix(guardian, Address::default(), true);
    fails_with(market.send_as(Role::Guardian, &[void]), 0, E::Unauthorized);
    assert_eq!(market.config_state().curator, curator);
    assert_eq!(market.config_state().curator_epoch, 1);

    let clear = market.set_curator_ix(guardian, Address::default(), false);
    market.send_as(Role::Guardian, &[clear]).unwrap();
    let config = market.config_state();
    assert_eq!(
        (config.curator, config.curator_epoch),
        (Address::default(), 1)
    );
    // Labels stop counting, and the old curator can write nothing.
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
    let set = market.set_label_ix(curator, payer, provider, 0, 20_000, EVIDENCE);
    fails_with(market.send_as(Role::Curator, &[set]), 0, E::Unauthorized);
    let clear_label = market.clear_label_ix(curator, provider, 0);
    fails_with(
        market.send_as(Role::Curator, &[clear_label]),
        0,
        E::Unauthorized,
    );
    assert_eq!(market.data(&trust_address(&provider)), trust_before);

    // The admin appoints again without void: the same grant counts again.
    market.appoint_curator();
    assert_eq!(market.config_state().curator_epoch, 1);
    guard(&mut market, 0).unwrap();
    assert_eq!(market.data(&trust_address(&provider)), trust_before);
}

#[test]
fn appointing_a_curator_with_void_stops_every_earlier_grant() {
    let mut market = Market::new();
    market.define("soc2");
    market.define("hipaa");
    market.appoint_curator();
    market.grant(0, 10_000).unwrap();
    guard(&mut market, 0).unwrap();
    let provider = market.provider.pubkey();
    let successor = market.alt_vault;
    let payer = market.deployer.pubkey();

    let void = market.set_curator_ix(market.admin_vault, successor, true);
    market.send_as(Role::Admin, &[void]).unwrap();
    let config = market.config_state();
    assert_eq!((config.curator, config.curator_epoch), (successor, 2));
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
    let old_write = market.set_label_ix(market.curator_vault, payer, provider, 1, 10_000, EVIDENCE);
    fails_with(
        market.send_as(Role::Curator, &[old_write]),
        0,
        E::Unauthorized,
    );

    // The successor does not hold the voided grant, so it cannot clear it, and it can
    // reuse the voided slot.
    let clear = market.clear_label_ix(successor, provider, 0);
    fails_with(
        market.send_as(Role::AltVault, &[clear]),
        0,
        E::LabelNotGranted,
    );
    let set = market.set_label_ix(successor, payer, provider, 1, 10_000, [6; 32]);
    market.send_as(Role::AltVault, &[set]).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(
        (
            trust.grants[0].label,
            trust.grants[0].epoch,
            trust.grants[0].granted_by
        ),
        (1, 2, successor)
    );
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
    guard(&mut market, 1).unwrap();

    // Reappointing the first curator without void leaves the voided grants void.
    let back = market.set_curator_ix(market.admin_vault, market.curator_vault, false);
    market.send_as(Role::Admin, &[back]).unwrap();
    assert_eq!(market.config_state().curator_epoch, 2);
    fails_with(guard(&mut market, 0), 0, E::LabelRequired);
    guard(&mut market, 1).unwrap();
}

#[test]
fn labels_survive_manifest_change_ban_unban_and_verifier_rotation() {
    let mut market = Market::new();
    market.attest(400);
    market.define("soc2");
    market.appoint_curator();
    market.grant(0, 10_000).unwrap();
    let provider = market.provider.pubkey();
    let before = market.data(&trust_address(&provider));
    let record_before = market.data(&market.provider_record);

    let change = ix(
        instruction::SetProviderManifest {
            manifest_hash: [43; 32],
        },
        vec![signer(provider, false), write(market.provider_record)],
    );
    market.send_as(Role::Provider, &[change]).unwrap();
    assert_ne!(
        market.data(&market.provider_record),
        record_before,
        "admission was revoked"
    );
    assert_eq!(market.data(&trust_address(&provider)), before);
    guard(&mut market, 0).unwrap();

    market.ban(Role::Guardian, true).unwrap();
    assert_eq!(market.data(&trust_address(&provider)), before);
    guard(&mut market, 0).unwrap();
    market.ban(Role::Admin, false).unwrap();
    assert_eq!(market.data(&trust_address(&provider)), before);

    let rotate = market.set_verifier_ix(market.admin_vault, market.stranger.pubkey());
    market.send_as(Role::Admin, &[rotate]).unwrap();
    assert_eq!(market.config_state().verifier_epoch, 2);
    assert_eq!(market.data(&trust_address(&provider)), before);
    guard(&mut market, 0).unwrap();
}

#[test]
fn verifier_rotation_refuses_the_live_curator() {
    let mut market = Market::new();
    market.appoint_curator();
    let rotate = market.set_verifier_ix(market.admin_vault, market.curator_vault);
    fails_with(market.send_as(Role::Admin, &[rotate]), 0, E::InvalidValue);
    assert_eq!(market.config_state().verifier, market.verifier.pubkey());
    assert_eq!(market.config_state().verifier_epoch, 1);
}

#[test]
fn vocabulary_is_admin_only_append_only_and_rejects_bad_names_duplicates_and_a_seventeenth_label() {
    let mut market = Market::new();
    assert_eq!(market.config_state().label_count, 0);
    let define = |m: &Market, role: Role, name: [u8; 16], meaning: [u8; 64]| {
        m.define_label_ix(m.key(role), m.payer_for(role), name, meaning)
    };

    // Admin only.
    for role in [
        Role::Guardian,
        Role::Verifier,
        Role::Curator,
        Role::Provider,
        Role::Buyer,
        Role::Stranger,
    ] {
        let attempt = define(&market, role, padded(b"soc2"), padded(b"SOC 2 Type II"));
        fails_with(market.send_cpi_as(role, &[attempt]), 0, E::Unauthorized);
    }
    assert!(market.label_def(&padded(b"soc2")).is_none());
    assert_eq!(market.config_state().label_count, 0);

    let soc2 = define(
        &market,
        Role::Admin,
        padded(b"soc2"),
        padded(b"SOC 2 Type II"),
    );
    market.send_as(Role::Admin, &[soc2]).unwrap();
    let def = market.label_def(&padded(b"soc2")).unwrap();
    assert_eq!(
        (def.id, def.name, def.meaning),
        (0, padded(b"soc2"), padded(b"SOC 2 Type II"))
    );
    assert_eq!(market.config_state().label_count, 1);
    let soc2_bytes = market.data(&label_address(&padded(b"soc2")));

    // Bad names and meanings fail whole: no account, no id consumed.
    let mut with_nul = padded::<16>(b"ab");
    with_nul[3] = b'c';
    let bad_names: Vec<[u8; 16]> = vec![
        padded(b"SOC2"),
        padded(b"soc-2"),
        padded(b"soc_2"),
        padded(b"soc 2"),
        padded(b"a"),
        [0; 16],
        with_nul,
        padded("caf\u{e9}".as_bytes()),
        padded(b"soc2\x1b"),
    ];
    for name in bad_names {
        let attempt = define(&market, Role::Admin, name, padded(b"meaning"));
        fails_with(market.send_as(Role::Admin, &[attempt]), 0, E::InvalidText);
        assert!(market.label_def(&name).is_none(), "{name:?}");
        assert_eq!(market.config_state().label_count, 1);
    }
    let bad_meanings: Vec<[u8; 64]> = vec![
        [0; 64],
        padded(b"line\nbreak"),
        padded(b"caf\xc3\xa9"),
        padded(b"\x1b[2J"),
    ];
    for meaning in bad_meanings {
        let attempt = define(&market, Role::Admin, padded(b"hipaa"), meaning);
        fails_with(market.send_as(Role::Admin, &[attempt]), 0, E::InvalidText);
        assert!(market.label_def(&padded(b"hipaa")).is_none());
        assert_eq!(market.config_state().label_count, 1);
    }

    // The account must sit at the address of the name argument, not of another name.
    let mut misplaced = define(&market, Role::Admin, padded(b"hipaa"), padded(b"HIPAA"));
    misplaced.accounts[3] = write(label_address(&padded(b"soc2")));
    assert_eq!(
        fails(market.send_as(Role::Admin, &[misplaced])),
        "InstructionError(0, InvalidSeeds)"
    );
    assert_eq!(market.data(&label_address(&padded(b"soc2"))), soc2_bytes);
    assert_eq!(market.config_state().label_count, 1);

    // A duplicate name fails at init and changes nothing.
    let duplicate = define(
        &market,
        Role::Admin,
        padded(b"soc2"),
        padded(b"something else"),
    );
    market.send_as(Role::Admin, &[duplicate]).unwrap_err();
    assert_eq!(market.data(&label_address(&padded(b"soc2"))), soc2_bytes);
    assert_eq!(market.config_state().label_count, 1);

    // Ids follow definition order. A name of the full 16 bytes is valid.
    let hipaa = define(&market, Role::Admin, padded(b"hipaa"), padded(b"HIPAA"));
    market.send_as(Role::Admin, &[hipaa]).unwrap();
    let full = *b"abcdefghijklmnop";
    let full_name = define(&market, Role::Admin, full, padded(b"sixteen bytes"));
    market.send_as(Role::Admin, &[full_name]).unwrap();
    assert_eq!(market.label_def(&padded(b"hipaa")).unwrap().id, 1);
    assert_eq!(market.label_def(&full).unwrap().id, 2);
    for index in 3..16 {
        let name: [u8; 16] = padded(label_name(index).as_bytes());
        let next = define(&market, Role::Admin, name, padded(b"meaning"));
        market.send_as(Role::Admin, &[next]).unwrap();
        assert_eq!(market.label_def(&name).unwrap().id as usize, index);
    }
    assert_eq!(market.config_state().label_count, 16);

    // A seventeenth label fails, and so does a duplicate once the vocabulary is full.
    let seventeenth: [u8; 16] = padded(b"l16");
    let attempt = define(&market, Role::Admin, seventeenth, padded(b"meaning"));
    fails_with(
        market.send_as(Role::Admin, &[attempt]),
        0,
        E::VocabularyFull,
    );
    assert!(market.label_def(&seventeenth).is_none());
    let again = define(
        &market,
        Role::Admin,
        padded(b"soc2"),
        padded(b"SOC 2 Type II"),
    );
    market.send_as(Role::Admin, &[again]).unwrap_err();
    assert_eq!(market.config_state().label_count, 16);
    assert_eq!(market.data(&label_address(&padded(b"soc2"))), soc2_bytes);
    // Ids were never reused or shifted.
    assert_eq!(market.label_def(&padded(b"soc2")).unwrap().id, 0);
    assert_eq!(market.label_def(&padded(b"hipaa")).unwrap().id, 1);
}

#[test]
fn grant_rejects_unknown_label_zero_evidence_past_and_far_expiry_and_a_ninth_label() {
    let mut market = Market::new();
    for index in 0..9 {
        market.define(&label_name(index));
    }
    market.appoint_curator();
    let provider = market.provider.pubkey();
    let curator = market.curator_vault;
    let payer = market.deployer.pubkey();
    let set = |m: &Market, label: u8, expires_at: i64, evidence: [u8; 32]| {
        m.set_label_ix(curator, payer, provider, label, expires_at, evidence)
    };

    // Every rejection leaves no trust record behind, including the one `init_if_needed` made.
    let rejected = [
        (9, 10_000, EVIDENCE, E::UnknownLabel),
        (255, 10_000, EVIDENCE, E::UnknownLabel),
        (0, 10_000, [0; 32], E::InvalidValue),
        (0, 100, EVIDENCE, E::InvalidDeadline),
        (0, 99, EVIDENCE, E::InvalidDeadline),
        (0, 0, EVIDENCE, E::InvalidDeadline),
        (0, -1, EVIDENCE, E::InvalidDeadline),
        (0, 100 + 400 * DAY + 1, EVIDENCE, E::InvalidDeadline),
        (0, i64::MAX, EVIDENCE, E::InvalidDeadline),
    ];
    for (label, expires_at, evidence, error) in rejected {
        let attempt = set(&market, label, expires_at, evidence);
        fails_with(market.send_as(Role::Curator, &[attempt]), 0, error);
        assert!(market.trust_of(&provider).is_none(), "{label} {expires_at}");
    }

    // Exactly 400 days is the last accepted deadline. Eight labels fit.
    let last = set(&market, 0, 100 + 400 * DAY, EVIDENCE);
    market.send_as(Role::Curator, &[last]).unwrap();
    for label in 1..8 {
        let next = set(&market, label, 10_000 + i64::from(label), [label; 32]);
        market.send_as(Role::Curator, &[next]).unwrap();
    }
    let full = market.data(&trust_address(&provider));
    let trust = market.trust_of(&provider).unwrap();
    assert!(trust
        .grants
        .iter()
        .enumerate()
        .all(|(slot, grant)| usize::from(grant.label) == slot && grant.expires_at != 0));

    // A ninth fails and changes nothing. Renewing one of the eight still works while full.
    let ninth = set(&market, 8, 10_000, EVIDENCE);
    fails_with(
        market.send_as(Role::Curator, &[ninth]),
        0,
        E::LabelSlotsFull,
    );
    assert_eq!(market.data(&trust_address(&provider)), full);
    let renew = set(&market, 3, 20_000, [33; 32]);
    market.send_as(Role::Curator, &[renew]).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(
        (trust.grants[3].expires_at, trust.grants[3].evidence_hash),
        (20_000, [33; 32])
    );

    // Clearing a slot makes room.
    let clear = market.clear_label_ix(curator, provider, 5);
    market.send_as(Role::Curator, &[clear]).unwrap();
    let ninth = set(&market, 8, 10_000, EVIDENCE);
    market.send_as(Role::Curator, &[ninth]).unwrap();
    assert_eq!(market.trust_of(&provider).unwrap().grants[5].label, 8);

    // A voided grant frees its slot: the next curator fills all eight again.
    let successor = market.alt_vault;
    let void = market.set_curator_ix(market.admin_vault, successor, true);
    market.send_as(Role::Admin, &[void]).unwrap();
    for label in 0..8 {
        let next = market.set_label_ix(successor, payer, provider, label, 10_000, [7; 32]);
        market.send_as(Role::AltVault, &[next]).unwrap();
    }
    let trust = market.trust_of(&provider).unwrap();
    assert!(trust.grants.iter().all(|grant| grant.epoch == 2));
    let ninth = market.set_label_ix(successor, payer, provider, 8, 10_000, [7; 32]);
    fails_with(
        market.send_as(Role::AltVault, &[ninth]),
        0,
        E::LabelSlotsFull,
    );
}

#[test]
fn information_text_must_be_printable_ascii_https_and_a_two_letter_jurisdiction() {
    let mut market = Market::new();
    market.define("soc2");
    market.appoint_curator();
    let provider = market.provider.pubkey();
    let curator = market.curator_vault;
    let payer = market.deployer.pubkey();
    let info = |m: &Market, operator: &[u8], jurisdiction: [u8; 2], website: &[u8], note: &[u8]| {
        m.set_info_ix(
            curator,
            payer,
            provider,
            operator,
            jurisdiction,
            website,
            note,
        )
    };

    type Rejected = (Vec<u8>, [u8; 2], Vec<u8>, Vec<u8>);
    let rejected: Vec<Rejected> = vec![
        (
            b"Ac\x1bme".to_vec(),
            *b"US",
            b"https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            "Acm\u{e9}".as_bytes().to_vec(),
            *b"US",
            b"https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"us",
            b"https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"U1",
            b"https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            [b'U', 0],
            b"https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b"http://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b"ftp://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b" https://acme.example".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b"https://acme.example/\x1b[2J".to_vec(),
            b"ok".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b"https://acme.example".to_vec(),
            b"line\nbreak".to_vec(),
        ),
        (
            b"Acme".to_vec(),
            *b"US",
            b"https://acme.example".to_vec(),
            b"\x7f".to_vec(),
        ),
    ];
    for (operator, jurisdiction, website, note) in &rejected {
        let attempt = info(&market, operator, *jurisdiction, website, note);
        fails_with(market.send_as(Role::Curator, &[attempt]), 0, E::InvalidText);
        assert!(
            market.trust_of(&provider).is_none(),
            "the failed init left nothing behind"
        );
    }

    let good = info(
        &market,
        b"Acme Compute, Inc.",
        *b"US",
        b"https://acme.example/trust",
        b"Audited 2026",
    );
    market.send_as(Role::Curator, &[good]).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(trust.provider, provider);
    assert_eq!(trust.info.operator, padded::<64>(b"Acme Compute, Inc."));
    assert_eq!(trust.info.jurisdiction, *b"US");
    assert_eq!(
        trust.info.website,
        padded::<96>(b"https://acme.example/trust")
    );
    assert_eq!(trust.info.note, padded::<160>(b"Audited 2026"));
    assert_eq!((trust.info_set_at, trust.info_set_by), (100, curator));
    assert!(trust.grants.iter().all(empty));

    // A rejected rewrite changes nothing. Empty website and no jurisdiction are valid.
    let before = market.data(&trust_address(&provider));
    for (operator, jurisdiction, website, note) in &rejected {
        let attempt = info(&market, operator, *jurisdiction, website, note);
        fails_with(market.send_as(Role::Curator, &[attempt]), 0, E::InvalidText);
    }
    assert_eq!(market.data(&trust_address(&provider)), before);
    market.clock(200);
    let blank = info(&market, b"", [0, 0], b"", b"");
    market.send_as(Role::Curator, &[blank]).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(trust.info.operator, [0; 64]);
    assert_eq!((trust.info.jurisdiction, trust.info_set_at), ([0, 0], 200));

    // Information and labels are independent writes on the same record.
    market.grant(0, 10_000).unwrap();
    let trust = market.trust_of(&provider).unwrap();
    assert_eq!(
        (
            trust.info_set_at,
            trust.grants[0].label,
            trust.grants[0].expires_at
        ),
        (200, 0, 10_000)
    );
}

#[test]
fn only_the_live_verifier_can_attest_and_rotation_retires_the_old_one() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let attest = |m: &Market, by: Address, expires_at: i64| {
        ix(
            instruction::AttestProvider {
                manifest_hash: MANIFEST,
                evidence_hash: EVIDENCE,
                expires_at,
            },
            vec![read(m.config), signer(by, false), write(m.provider_record)],
        )
    };
    let before = market.data(&market.provider_record);

    // Every other role, the admin and the stranger among them, is refused with the program's own error.
    let others = ROLES
        .into_iter()
        .chain([Role::Curator])
        .filter(|role| !matches!(role, Role::Verifier));
    for role in others {
        let attempt = attest(&market, market.key(role), 400);
        fails_with(market.send_as(role, &[attempt]), 0, E::Unauthorized);
        assert_eq!(market.data(&market.provider_record), before);
    }

    let live = attest(&market, market.verifier.pubkey(), 400);
    market.send_as(Role::Verifier, &[live]).unwrap();
    assert_eq!(market.record_of(&provider).verifier_epoch, 1);

    // After rotation the old verifier is refused and the new one is accepted.
    let rotate = market.set_verifier_ix(market.admin_vault, market.buyer.pubkey());
    market.send_as(Role::Admin, &[rotate]).unwrap();
    assert_eq!(market.config_state().verifier_epoch, 2);
    let rotated_out = market.data(&market.provider_record);
    let old = attest(&market, market.verifier.pubkey(), 500);
    fails_with(market.send_as(Role::Verifier, &[old]), 0, E::Unauthorized);
    assert_eq!(market.data(&market.provider_record), rotated_out);
    let new = attest(&market, market.buyer.pubkey(), 500);
    market.send_as(Role::Buyer, &[new]).unwrap();
    let record = market.record_of(&provider);
    assert_eq!((record.expires_at, record.verifier_epoch), (500, 2));
}

#[test]
fn attest_provider_rejects_a_bad_deadline_manifest_evidence_and_a_banned_provider() {
    let mut market = Market::new();
    let provider = market.provider.pubkey();
    let verifier = market.verifier.pubkey();
    let attest = |m: &Market, manifest_hash: [u8; 32], evidence_hash: [u8; 32], expires_at: i64| {
        ix(
            instruction::AttestProvider {
                manifest_hash,
                evidence_hash,
                expires_at,
            },
            vec![
                read(m.config),
                signer(verifier, false),
                write(m.provider_record),
            ],
        )
    };
    let before = market.data(&market.provider_record);

    // The clock reads 100. Each rejection leaves the provider record as it was.
    let rejected = [
        (MANIFEST, EVIDENCE, 100, E::InvalidDeadline),
        (MANIFEST, EVIDENCE, 99, E::InvalidDeadline),
        (MANIFEST, EVIDENCE, 100 + DAY + 1, E::InvalidDeadline),
        (MANIFEST, EVIDENCE, i64::MAX, E::InvalidDeadline),
        (MANIFEST, EVIDENCE, i64::MIN, E::InvalidDeadline),
        ([43; 32], EVIDENCE, 400, E::WrongManifest),
        (MANIFEST, [0; 32], 400, E::InvalidValue),
    ];
    for (manifest_hash, evidence_hash, expires_at, error) in rejected {
        let attempt = attest(&market, manifest_hash, evidence_hash, expires_at);
        fails_with(market.send_as(Role::Verifier, &[attempt]), 0, error);
        assert_eq!(market.data(&market.provider_record), before, "{expires_at}");
    }

    // Exactly 24 hours ahead is the last accepted deadline.
    let last = attest(&market, MANIFEST, EVIDENCE, 100 + DAY);
    market.send_as(Role::Verifier, &[last]).unwrap();
    let record = market.record_of(&provider);
    assert_eq!(
        (
            record.expires_at,
            record.evidence_hash,
            record.verifier_epoch
        ),
        (100 + DAY, EVIDENCE, 1)
    );

    // A banned provider cannot be attested, and lifting the ban does not restore an attestation.
    market.ban(Role::Guardian, true).unwrap();
    let banned = market.data(&market.provider_record);
    let attempt = attest(&market, MANIFEST, EVIDENCE, 400);
    fails_with(
        market.send_as(Role::Verifier, &[attempt]),
        0,
        E::ProviderBanned,
    );
    assert_eq!(market.data(&market.provider_record), banned);
    market.ban(Role::Admin, false).unwrap();
    assert_eq!(market.record_of(&provider).expires_at, 0);
    let again = attest(&market, MANIFEST, EVIDENCE, 400);
    market.send_as(Role::Verifier, &[again]).unwrap();
    assert_eq!(market.record_of(&provider).expires_at, 400);
}
