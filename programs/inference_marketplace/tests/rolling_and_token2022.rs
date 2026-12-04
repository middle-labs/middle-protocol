mod common;

use anchor_lang::prelude::Address;
use anchor_spl::token_interface::spl_token_2022::{
    self,
    extension::{
        default_account_state::instruction::initialize_default_account_state,
        metadata_pointer::instruction::initialize as init_metadata_pointer,
        transfer_fee::instruction::initialize_transfer_fee_config,
        transfer_hook::instruction::initialize as init_transfer_hook, ExtensionType,
    },
    state::{AccountState, Mint as Mint2022},
};
use common::{
    allowed_mint_address, create_token_account, create_token_account_with_program, fails,
    fails_with, fee_vault_address, ix, mint_tokens_with_program, payout_address, pda, proof, read,
    send, signer, write, Market, Role, CHANNEL_ID, DAY, INSTRUCTIONS, MANIFEST, SYSTEM, TOKEN,
    TOKEN_2022,
};
use inference_marketplace::{instruction, MarketplaceError, ID};
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_system_interface::instruction as system_instruction;

fn create_token2022_mint(
    market: &mut Market,
    decimals: u8,
    extensions: &[ExtensionType],
    pre_init_ixs: Vec<Instruction>,
    mint_kp: &Keypair,
) -> Address {
    let space = ExtensionType::try_calculate_account_len::<Mint2022>(extensions).unwrap();
    let rent = market.svm.minimum_balance_for_rent_exemption(space);
    let create = system_instruction::create_account(
        &market.deployer.pubkey(),
        &mint_kp.pubkey(),
        rent,
        space as u64,
        &TOKEN_2022,
    );
    let init_mint = spl_token_2022::instruction::initialize_mint2(
        &TOKEN_2022,
        &mint_kp.pubkey(),
        &market.deployer.pubkey(),
        Some(&market.deployer.pubkey()),
        decimals,
    )
    .unwrap();
    let mut ixs = vec![create];
    ixs.extend(pre_init_ixs);
    ixs.push(init_mint);
    send(&mut market.svm, &market.deployer, &[mint_kp], &ixs).unwrap();
    mint_kp.pubkey()
}

fn register_mint_ix(
    market: &Market,
    authority: Address,
    mint: Address,
    token_program: Address,
) -> Instruction {
    ix(
        instruction::RegisterMint {},
        vec![
            read(market.config),
            signer(authority, false),
            signer(market.deployer.pubkey(), true),
            read(mint),
            write(allowed_mint_address(&mint)),
            write(fee_vault_address(&mint)),
            read(INSTRUCTIONS),
            read(token_program),
            read(SYSTEM),
        ],
    )
}

fn set_mint_enabled_ix(
    market: &Market,
    authority: Address,
    mint: Address,
    enabled: bool,
) -> Instruction {
    ix(
        instruction::SetMintEnabled { enabled },
        vec![
            read(market.config),
            signer(authority, false),
            write(allowed_mint_address(&mint)),
            read(INSTRUCTIONS),
        ],
    )
}

fn set_payout_ix(market: &Market, payout_owner: Address) -> Instruction {
    ix(
        instruction::SetProviderPayout { payout_owner },
        vec![
            read(market.config),
            signer(market.provider.pubkey(), true),
            read(market.provider_record),
            write(payout_address(&market.provider.pubkey())),
            read(SYSTEM),
        ],
    )
}

fn top_up_ix(
    market: &Market,
    sequence: u64,
    mint: Address,
    buyer_tokens: Address,
    token_program: Address,
    additional_deposit: u64,
    new_expires_at: i64,
) -> Instruction {
    ix(
        instruction::TopUpChannel {
            additional_deposit,
            new_expires_at,
        },
        vec![
            write(market.config),
            signer(market.buyer.pubkey(), true),
            read(market.provider_record),
            write(market.channel(sequence)),
            read(mint),
            write(buyer_tokens),
            write(market.vault(sequence)),
            read(token_program),
            read(allowed_mint_address(&mint)),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn close_channel_ix(
    market: &Market,
    sequence: u64,
    mint: Address,
    buyer_tokens: Address,
    provider_tokens: Address,
    token_program: Address,
    cumulative: u64,
) -> Instruction {
    ix(
        instruction::CloseChannel { cumulative },
        vec![
            write(market.channel(sequence)),
            signer(market.buyer.pubkey(), true),
            signer(market.provider.pubkey(), false),
            read(mint),
            write(market.vault(sequence)),
            write(buyer_tokens),
            write(provider_tokens),
            write(fee_vault_address(&mint)),
            read(token_program),
            write(market.provider_stats),
            read(payout_address(&market.provider.pubkey())),
        ],
    )
}

#[test]
fn provider_payout_routes_settlement_to_external_address_and_rejects_bypass() {
    let mut market = Market::new();
    market.clock(1_000);
    market.attest(1_000 + DAY);
    market.open(0, 1_000 + DAY, 250).unwrap();

    // Invalid payout owners are rejected: zero, program ID, and protocol treasury.
    for bad in [SYSTEM, ID, market.treasury_vault] {
        let bad_ix = set_payout_ix(&market, bad);
        fails_with(
            send(&mut market.svm, &market.provider, &[], &[bad_ix]),
            0,
            MarketplaceError::InvalidValue,
        );
    }

    // Set Lyber rolling-credit deposit wallet as payout_owner.
    let lyber_deposit = Keypair::new().pubkey();
    let lyber_tokens = create_token_account(
        &mut market.svm,
        &market.deployer,
        market.mint,
        lyber_deposit,
    );
    let set_ix = set_payout_ix(&market, lyber_deposit);
    send(&mut market.svm, &market.provider, &[], &[set_ix]).unwrap();
    assert_eq!(
        market
            .payout_state(&market.provider.pubkey())
            .unwrap()
            .payout_owner,
        lyber_deposit
    );

    // Attempting to settle to provider's own ATA now fails (cannot bypass ProviderPayout).
    fails_with(
        market.settle(0, 400),
        1,
        MarketplaceError::InvalidTokenAccount,
    );

    // Attempting to spoof ProviderPayout PDA with an uninitialized account fails.
    let mut spoof = market.settle_ix(0, 400);
    spoof.accounts[9] = read(market.stranger.pubkey());
    let p = proof(&market.buyer, market.channel(0), 400);
    fails_with(
        send(&mut market.svm, &market.provider, &[], &[p, spoof]),
        1,
        MarketplaceError::InvalidValue,
    );

    // Settling to Lyber's ATA succeeds: Lyber receives 390, fee_vault receives 10, provider ATA stays 0.
    let mut to_lyber = market.settle_ix(0, 400);
    to_lyber.accounts[3] = write(lyber_tokens);
    let p = proof(&market.buyer, market.channel(0), 400);
    send(&mut market.svm, &market.provider, &[], &[p, to_lyber]).unwrap();
    assert_eq!(market.balance(lyber_tokens), 390);
    assert_eq!(market.balance(market.provider_tokens), 0);
    assert_eq!(market.balance(market.fee_vault), 10);
    assert_eq!(
        market.stats_of(&market.provider.pubkey()).fee_bearing_units,
        400
    );

    // Resetting payout_owner back to provider resumes settling to provider's ATA.
    let reset_ix = set_payout_ix(&market, market.provider.pubkey());
    send(&mut market.svm, &market.provider, &[], &[reset_ix]).unwrap();
    market.settle(0, 800).unwrap();
    assert_eq!(market.balance(market.provider_tokens), 390);
    assert_eq!(market.balance(lyber_tokens), 390);
}

#[test]
fn rolling_channel_top_up_extends_deposit_and_deadline_within_exposure_cap() {
    let mut market = Market::new();
    market.clock(1_000);
    market.attest(1_000 + DAY);

    // Configure circuit breaker: max unsettled per channel = 1,000; rolling window = 2,000 / day.
    let cb = market.set_circuit_breaker_ix(market.admin_vault, 1_000, 2_000, DAY);
    market.send_as(Role::Admin, &[cb]).unwrap();

    market
        .open_with_deposit(0, 1_000, 1_000 + 2 * DAY, 250)
        .unwrap();
    // Settle 800 -> unsettled exposure drops to 200.
    market.settle(0, 800).unwrap();

    // Advance 1 day (re-attest provider) and roll the channel: +800 deposit (unsettled = 1,000),
    // extend deadline to now + 7 days!
    let t2 = 1_000 + DAY;
    market.clock(t2);
    market.attest(t2 + DAY);
    let roll = top_up_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        TOKEN,
        800,
        t2 + 7 * DAY,
    );
    send(&mut market.svm, &market.buyer, &[], &[roll]).unwrap();

    // +1 more deposit while unsettled is already at max_channel_deposit (1,000) trips circuit breaker.
    let over_cap = top_up_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        TOKEN,
        1,
        t2 + 7 * DAY,
    );
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[over_cap]),
        0,
        MarketplaceError::CircuitBreakerTripped,
    );

    // Shortening expiry or exceeding 7 days from now fails.
    let shorten = top_up_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        TOKEN,
        0,
        t2 + 6 * DAY,
    );
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[shorten]),
        0,
        MarketplaceError::InvalidDeadline,
    );
    let too_far = top_up_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        TOKEN,
        0,
        t2 + 7 * DAY + 1,
    );
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[too_far]),
        0,
        MarketplaceError::InvalidDeadline,
    );

    // No-op top-up (0 deposit, unchanged deadline) fails.
    let noop = top_up_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        TOKEN,
        0,
        t2 + 7 * DAY,
    );
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[noop]),
        0,
        MarketplaceError::InvalidValue,
    );

    // Settling cumulative 1,600 (beyond the original 1,000 deposit) succeeds on the rolled channel.
    market.settle(0, 1_600).unwrap();
    assert_eq!(market.balance(market.vault(0)), 200);
    assert_eq!(market.balance(market.provider_tokens), 1_560);
    assert_eq!(market.balance(market.fee_vault), 40);
}

#[test]
fn cooperative_close_channel_settles_final_and_refunds_remainder_immediately() {
    let mut market = Market::new();
    market.clock(1_000);
    market.attest(1_000 + DAY);
    market
        .open_with_deposit(0, 1_000, 1_000 + 7 * DAY, 250)
        .unwrap();
    market.settle(0, 200).unwrap();

    // Route payouts to Lyber deposit address before closing.
    let lyber = Keypair::new().pubkey();
    let lyber_tokens = create_token_account(&mut market.svm, &market.deployer, market.mint, lyber);
    let set_ix = set_payout_ix(&market, lyber);
    send(&mut market.svm, &market.provider, &[], &[set_ix]).unwrap();

    let buyer_before = market.balance(market.buyer_tokens);

    // Cumulative below already-settled fails.
    let bad_cum = close_channel_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        lyber_tokens,
        TOKEN,
        199,
    );
    fails_with(
        send(
            &mut market.svm,
            &market.buyer,
            &[&market.provider],
            &[bad_cum],
        ),
        0,
        MarketplaceError::InvalidCumulative,
    );

    // Cooperative close at cumulative = 600 (delta = 400 -> 390 Lyber, 10 fee; 400 refunded to buyer).
    let close = close_channel_ix(
        &market,
        0,
        market.mint,
        market.buyer_tokens,
        lyber_tokens,
        TOKEN,
        600,
    );
    send(
        &mut market.svm,
        &market.buyer,
        &[&market.provider],
        &[close],
    )
    .unwrap();

    assert_eq!(market.balance(lyber_tokens), 390);
    assert_eq!(market.balance(market.fee_vault), 15); // 5 from settle(200) + 10 from close delta(400)
    assert_eq!(market.balance(market.buyer_tokens), buyer_before + 400);
    assert!(market.data(&market.channel(0)).is_none());
    assert!(market.data(&market.vault(0)).is_none());

    // Zero-delta cooperative close refunds 100% of remaining deposit immediately.
    market
        .open_with_deposit(1, 500, 1_000 + 7 * DAY, 250)
        .unwrap();
    let before_zero = market.balance(market.buyer_tokens);
    let close_zero = close_channel_ix(
        &market,
        1,
        market.mint,
        market.buyer_tokens,
        lyber_tokens,
        TOKEN,
        0,
    );
    send(
        &mut market.svm,
        &market.buyer,
        &[&market.provider],
        &[close_zero],
    )
    .unwrap();
    assert_eq!(market.balance(market.buyer_tokens), before_zero + 500);
    assert!(market.data(&market.channel(1)).is_none());
}

#[test]
fn token2022_usd_mint_full_lifecycle_and_dangerous_extensions_rejected() {
    let mut market = Market::new();
    market.clock(1_000);
    market.attest(1_000 + DAY);
    let deployer_pk = market.deployer.pubkey();

    // 1. Safe Token-2022 6-decimal USD mint (MetadataPointer + DefaultAccountState::Initialized).
    let usd22_kp = Keypair::new();
    let usd22 = create_token2022_mint(
        &mut market,
        6,
        &[
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
        ],
        vec![
            init_metadata_pointer(
                &TOKEN_2022,
                &usd22_kp.pubkey(),
                Some(deployer_pk),
                Some(usd22_kp.pubkey()),
            )
            .unwrap(),
            initialize_default_account_state(
                &TOKEN_2022,
                &usd22_kp.pubkey(),
                &AccountState::Initialized,
            )
            .unwrap(),
        ],
        &usd22_kp,
    );

    let buyer_usd22 = create_token_account_with_program(
        &mut market.svm,
        &market.deployer,
        usd22,
        market.buyer.pubkey(),
        TOKEN_2022,
    );
    let lyber = Keypair::new().pubkey();
    let lyber_usd22 = create_token_account_with_program(
        &mut market.svm,
        &market.deployer,
        usd22,
        lyber,
        TOKEN_2022,
    );
    let treasury_usd22 = create_token_account_with_program(
        &mut market.svm,
        &market.deployer,
        usd22,
        market.treasury_vault,
        TOKEN_2022,
    );
    mint_tokens_with_program(
        &mut market.svm,
        &market.deployer,
        usd22,
        buyer_usd22,
        10_000,
        TOKEN_2022,
    );

    let open_usd22 = |market: &Market, seq: u64, deposit: u64| {
        let buyer_seq = pda(&[b"buyer", market.buyer.pubkey().as_ref()]);
        ix(
            instruction::OpenChannel {
                sequence: seq,
                channel_id: CHANNEL_ID,
                deposit,
                expires_at: 1_000 + 2 * DAY,
                max_fee_bps: 250,
                expected_manifest_hash: MANIFEST,
            },
            vec![
                write(market.config),
                signer(market.buyer.pubkey(), true),
                write(buyer_seq),
                read(market.provider_record),
                write(market.channel(seq)),
                read(usd22),
                write(buyer_usd22),
                write(market.vault(seq)),
                read(TOKEN_2022),
                read(SYSTEM),
                read(allowed_mint_address(&usd22)),
            ],
        )
    };

    // Unregistered secondary mint is rejected.
    let pre_reg = open_usd22(&market, 0, 1_000);
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[pre_reg]),
        0,
        MarketplaceError::MintDisabled,
    );

    // Admin CPI registers the safe Token-2022 USD mint + initializes its Token-2022 fee_vault.
    let reg = register_mint_ix(&market, market.admin_vault, usd22, TOKEN_2022);
    market.send_as(Role::Admin, &[reg]).unwrap();
    let allowed = market.allowed_mint_state(&usd22).unwrap();
    assert!(allowed.enabled);
    assert_eq!(allowed.token_program, TOKEN_2022);

    // Set Lyber payout address and open, top up, settle, close, and withdraw fees in Token-2022!
    let set_p = set_payout_ix(&market, lyber);
    send(&mut market.svm, &market.provider, &[], &[set_p]).unwrap();

    let open0 = open_usd22(&market, 0, 1_000);
    send(&mut market.svm, &market.buyer, &[], &[open0]).unwrap();
    let top0 = top_up_ix(
        &market,
        0,
        usd22,
        buyer_usd22,
        TOKEN_2022,
        500,
        1_000 + 5 * DAY,
    );
    send(&mut market.svm, &market.buyer, &[], &[top0]).unwrap();

    let settle0 = ix(
        instruction::Settle { cumulative: 800 },
        vec![
            write(market.channel(0)),
            read(usd22),
            write(market.vault(0)),
            write(lyber_usd22),
            write(fee_vault_address(&usd22)),
            read(INSTRUCTIONS),
            read(TOKEN_2022),
            write(market.provider_stats),
            read(market.governance),
            read(payout_address(&market.provider.pubkey())),
        ],
    );
    let p0 = proof(&market.buyer, market.channel(0), 800);
    send(&mut market.svm, &market.provider, &[], &[p0, settle0]).unwrap();
    assert_eq!(market.balance(lyber_usd22), 780);
    assert_eq!(market.balance(fee_vault_address(&usd22)), 20);

    // Guardian emergency-disables secondary mint -> new open & top_up fail, but existing settle/close still work!
    let disable = set_mint_enabled_ix(&market, market.guardian_vault, usd22, false);
    market.send_as(Role::Guardian, &[disable]).unwrap();
    let open1 = open_usd22(&market, 1, 500);
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[open1]),
        0,
        MarketplaceError::MintDisabled,
    );
    let top_disabled = top_up_ix(
        &market,
        0,
        usd22,
        buyer_usd22,
        TOKEN_2022,
        100,
        1_000 + 6 * DAY,
    );
    fails_with(
        send(&mut market.svm, &market.buyer, &[], &[top_disabled]),
        0,
        MarketplaceError::MintDisabled,
    );

    // Guardian cannot re-enable.
    let guard_enable = set_mint_enabled_ix(&market, market.guardian_vault, usd22, true);
    fails_with(
        market.send_as(Role::Guardian, &[guard_enable]),
        0,
        MarketplaceError::Unauthorized,
    );

    // Existing Token-2022 channel still closes cleanly while mint is disabled, and fees sweep cleanly!
    let close0 = close_channel_ix(
        &market,
        0,
        usd22,
        buyer_usd22,
        lyber_usd22,
        TOKEN_2022,
        1_200,
    );
    send(
        &mut market.svm,
        &market.buyer,
        &[&market.provider],
        &[close0],
    )
    .unwrap();
    assert_eq!(market.balance(lyber_usd22), 1_170);
    assert_eq!(market.balance(fee_vault_address(&usd22)), 30);

    let sweep = ix(
        instruction::WithdrawFees {},
        vec![
            read(market.config),
            read(usd22),
            write(fee_vault_address(&usd22)),
            write(treasury_usd22),
            read(TOKEN_2022),
        ],
    );
    send(&mut market.svm, &market.stranger, &[], &[sweep]).unwrap();
    assert_eq!(market.balance(treasury_usd22), 30);
    assert_eq!(market.balance(fee_vault_address(&usd22)), 0);

    // 2. Dangerous Token-2022 extensions and wrong decimals are ALL rejected at register_mint!
    let kp_fee = Keypair::new();
    let fee_mint = create_token2022_mint(
        &mut market,
        6,
        &[ExtensionType::TransferFeeConfig],
        vec![initialize_transfer_fee_config(
            &TOKEN_2022,
            &kp_fee.pubkey(),
            Some(&deployer_pk),
            Some(&deployer_pk),
            0,
            0,
        )
        .unwrap()],
        &kp_fee,
    );
    let reg_fee = register_mint_ix(&market, market.admin_vault, fee_mint, TOKEN_2022);
    fails_with(
        market.send_as(Role::Admin, &[reg_fee]),
        0,
        MarketplaceError::InvalidMint,
    );

    let kp_hook = Keypair::new();
    let hook_mint = create_token2022_mint(
        &mut market,
        6,
        &[ExtensionType::TransferHook],
        vec![
            init_transfer_hook(&TOKEN_2022, &kp_hook.pubkey(), Some(deployer_pk), Some(ID))
                .unwrap(),
        ],
        &kp_hook,
    );
    let reg_hook = register_mint_ix(&market, market.admin_vault, hook_mint, TOKEN_2022);
    fails_with(
        market.send_as(Role::Admin, &[reg_hook]),
        0,
        MarketplaceError::InvalidMint,
    );

    let kp_perm = Keypair::new();
    let perm_mint = create_token2022_mint(
        &mut market,
        6,
        &[ExtensionType::PermanentDelegate],
        vec![spl_token_2022::instruction::initialize_permanent_delegate(
            &TOKEN_2022,
            &kp_perm.pubkey(),
            &deployer_pk,
        )
        .unwrap()],
        &kp_perm,
    );
    let reg_perm = register_mint_ix(&market, market.admin_vault, perm_mint, TOKEN_2022);
    fails_with(
        market.send_as(Role::Admin, &[reg_perm]),
        0,
        MarketplaceError::InvalidMint,
    );

    let kp_frozen = Keypair::new();
    let frozen_mint = create_token2022_mint(
        &mut market,
        6,
        &[ExtensionType::DefaultAccountState],
        vec![initialize_default_account_state(
            &TOKEN_2022,
            &kp_frozen.pubkey(),
            &AccountState::Frozen,
        )
        .unwrap()],
        &kp_frozen,
    );
    let reg_frozen = register_mint_ix(&market, market.admin_vault, frozen_mint, TOKEN_2022);
    fails_with(
        market.send_as(Role::Admin, &[reg_frozen]),
        0,
        MarketplaceError::InvalidMint,
    );

    let kp_dec9 = Keypair::new();
    let dec9_mint = create_token2022_mint(&mut market, 9, &[], vec![], &kp_dec9);
    let reg_dec9 = register_mint_ix(&market, market.admin_vault, dec9_mint, TOKEN_2022);
    fails_with(
        market.send_as(Role::Admin, &[reg_dec9]),
        0,
        MarketplaceError::InvalidMint,
    );

    // Canonical Config.mint cannot be re-registered via register_mint.
    let reg_dup = register_mint_ix(&market, market.admin_vault, market.mint, TOKEN);
    let err = fails(market.send_as(Role::Admin, &[reg_dup]));
    assert!(!err.is_empty());
}
