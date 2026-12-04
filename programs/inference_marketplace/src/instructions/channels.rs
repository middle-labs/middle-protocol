use anchor_lang::{prelude::*, AccountDeserialize};
use anchor_spl::{
    associated_token::get_associated_token_address_with_program_id,
    mint, token,
    token_interface::{
        self,
        spl_token_2022::{
            extension::{
                default_account_state::DefaultAccountState, BaseStateWithExtensions, ExtensionType,
                PodStateWithExtensions,
            },
            pod::PodMint,
            state::AccountState,
        },
        CloseAccount, Mint, Token2022, TokenAccount, TokenInterface, TransferChecked,
    },
};

use crate::{
    events::{ChannelClosed, ChannelSettled, ChannelToppedUp},
    rules::{
        can_reclaim_channel, check_and_record_inflow, check_and_record_top_up,
        is_current_attestation, is_valid_cumulative, is_valid_deadline, is_valid_top_up_deadline,
        settlement_amounts,
    },
    voucher::validate_voucher,
    AllowedMint, BuyerSequence, Channel, Config, GovernanceQueue, MarketplaceError, Provider,
    ProviderPayout, ProviderStats, ID, STABLECOIN_DECIMALS,
};

const MAX_CHANNEL_SECONDS: i64 = 7 * 24 * 60 * 60;

/// Enforces that a mint is a 6-decimal USD-denominated SPL Token or Token-2022 mint
/// with strictly safe extensions (fail-closed allowlist: rejects TransferFee, TransferHook,
/// PermanentDelegate, NonTransferable, MintCloseAuthority, DefaultAccountState::Frozen,
/// ConfidentialTransfer, InterestBearing, ScaledUiAmount, CpiGuard, and any unknown extension).
#[inline(never)]
pub(crate) fn validate_usd_mint(
    mint: &InterfaceAccount<Mint>,
    token_program: &Interface<TokenInterface>,
) -> Result<()> {
    let mint_view: &AccountView = mint.as_ref();
    let token_program_id = token_program.address();
    require!(
        mint_view.owned_by(token_program_id),
        MarketplaceError::InvalidMint
    );
    require_eq!(
        mint.decimals(),
        STABLECOIN_DECIMALS,
        MarketplaceError::InvalidMint
    );
    if *token_program_id == Token2022::id() {
        let data = mint_view.try_borrow()?;
        let state = PodStateWithExtensions::<PodMint>::unpack(&data)
            .map_err(|_| ProgramError::from(MarketplaceError::InvalidMint))?;
        let extensions = state
            .get_extension_types()
            .map_err(|_| ProgramError::from(MarketplaceError::InvalidMint))?;
        for ext in extensions {
            match ext {
                ExtensionType::MetadataPointer
                | ExtensionType::TokenMetadata
                | ExtensionType::GroupPointer
                | ExtensionType::GroupMemberPointer
                | ExtensionType::TokenGroup
                | ExtensionType::TokenGroupMember
                | ExtensionType::Pausable => {}
                ExtensionType::DefaultAccountState => {
                    let default_state = state
                        .get_extension::<DefaultAccountState>()
                        .map_err(|_| ProgramError::from(MarketplaceError::InvalidMint))?;
                    require!(
                        default_state.state == AccountState::Initialized as u8,
                        MarketplaceError::InvalidMint
                    );
                }
                _ => return Err(MarketplaceError::InvalidMint.into()),
            }
        }
    }
    Ok(())
}

/// Ensures `mint` is either the canonical `Config.mint` (USDC) or an enabled `AllowedMint` PDA
/// matching `(mint, token_program)`.
#[inline(never)]
pub(crate) fn require_allowed_mint(
    config: &Config,
    mint: &Address,
    token_program: &Address,
    allowed_mint: &UncheckedAccount,
) -> Result<()> {
    let (expected_pda, _) = find_program_address(&[b"mint", mint.as_ref()], &ID);
    require_keys_eq!(
        *allowed_mint.address(),
        expected_pda,
        MarketplaceError::MintDisabled
    );
    if *mint == config.mint {
        return Ok(());
    }
    let view: &AccountView = allowed_mint.as_ref();
    require!(view.owned_by(&ID), MarketplaceError::MintDisabled);
    let data = view.try_borrow()?;
    let mut slice: &[u8] = &data;
    let record = AllowedMint::try_deserialize(&mut slice)
        .map_err(|_| ProgramError::from(MarketplaceError::MintDisabled))?;
    require!(
        record.enabled && record.mint == *mint && record.token_program == *token_program,
        MarketplaceError::MintDisabled
    );
    Ok(())
}

/// Resolves the settlement payout owner for `provider` from the deterministic `ProviderPayout` PDA.
/// If uninitialized (System-owned, 0 bytes), defaults to `provider`. Otherwise unbypassably returns
/// `ProviderPayout.payout_owner`.
#[inline(never)]
pub(crate) fn resolve_payout_owner(
    provider_payout: &UncheckedAccount,
    provider: &Address,
) -> Result<Address> {
    let (expected_pda, _) = find_program_address(&[b"payout", provider.as_ref()], &ID);
    require_keys_eq!(
        *provider_payout.address(),
        expected_pda,
        MarketplaceError::InvalidValue
    );
    let view: &AccountView = provider_payout.as_ref();
    if view.owned_by(&System::id()) && view.data_len() == 0 {
        return Ok(*provider);
    }
    require!(view.owned_by(&ID), MarketplaceError::InvalidValue);
    let data = view.try_borrow()?;
    let mut slice: &[u8] = &data;
    let record = ProviderPayout::try_deserialize(&mut slice)
        .map_err(|_| ProgramError::from(MarketplaceError::InvalidValue))?;
    require!(
        record.provider == *provider && record.payout_owner != Address::default(),
        MarketplaceError::InvalidValue
    );
    Ok(record.payout_owner)
}

#[inline(never)]
pub(crate) fn cpi_transfer_checked<'a, F, T, A>(
    token_program: &'a Interface<TokenInterface>,
    from: &'a mut F,
    mint: &'a InterfaceAccount<Mint>,
    to: &'a mut T,
    authority: &'a A,
    signer_seeds: &'a [&'a [&'a [u8]]],
    amount: u64,
) -> Result<()>
where
    F: anchor_lang::ToCpiHandleMut + ?Sized,
    T: anchor_lang::ToCpiHandleMut + ?Sized,
    A: anchor_lang::ToCpiHandle + ?Sized,
{
    let accounts = TransferChecked {
        from: from.try_to_cpi_handle_mut()?,
        mint: mint.to_cpi_handle(),
        to: to.try_to_cpi_handle_mut()?,
        authority: authority.to_cpi_handle(),
    };
    let ctx = if signer_seeds.is_empty() {
        CpiContext::<_, 4>::new(token_program.address(), accounts)
    } else {
        CpiContext::<_, 4>::new_with_signer(token_program.address(), accounts, signer_seeds)
    };
    token_interface::transfer_checked(ctx, amount, STABLECOIN_DECIMALS)
}

#[inline(never)]
pub(crate) fn cpi_close_account<'a, Acc, Dest, Auth>(
    token_program: &'a Interface<TokenInterface>,
    account: &'a mut Acc,
    destination: &'a mut Dest,
    authority: &'a Auth,
    signer_seeds: &'a [&'a [&'a [u8]]],
) -> Result<()>
where
    Acc: anchor_lang::ToCpiHandleMut + ?Sized,
    Dest: anchor_lang::ToCpiHandleMut + ?Sized,
    Auth: anchor_lang::ToCpiHandle + ?Sized,
{
    let accounts = CloseAccount {
        account: account.try_to_cpi_handle_mut()?,
        destination: destination.try_to_cpi_handle_mut()?,
        authority: authority.to_cpi_handle(),
    };
    let ctx = CpiContext::<_, 3>::new_with_signer(token_program.address(), accounts, signer_seeds);
    token_interface::close_account(ctx)
}

pub(crate) fn open_channel(
    ctx: &mut Context<OpenChannel>,
    sequence: u64,
    channel_id: [u8; 32],
    deposit: u64,
    expires_at: i64,
    max_fee_bps: u16,
    expected_manifest_hash: [u8; 32],
) -> Result<()> {
    let config = &mut ctx.accounts.config;
    let provider = &ctx.accounts.provider_record;
    let now = Clock::get()?.unix_timestamp;
    require!(!config.paused, MarketplaceError::Paused);
    require!(!provider.banned, MarketplaceError::ProviderBanned);
    require!(
        is_current_attestation(
            provider.verifier_epoch,
            config.verifier_epoch,
            provider.expires_at,
            now,
        ),
        MarketplaceError::AttestationRequired
    );
    require!(
        provider.manifest_hash == expected_manifest_hash,
        MarketplaceError::WrongManifest
    );
    require_keys_neq!(
        provider.provider,
        config.treasury,
        MarketplaceError::InvalidValue
    );
    require!(
        deposit > 0 && channel_id != [0; 32],
        MarketplaceError::InvalidValue
    );
    require!(
        is_valid_deadline(now, expires_at, MAX_CHANNEL_SECONDS),
        MarketplaceError::InvalidDeadline
    );
    validate_usd_mint(&ctx.accounts.mint, &ctx.accounts.token_program)?;
    let mint = *ctx.accounts.mint.address();
    let token_program_id = *ctx.accounts.token_program.address();
    require_allowed_mint(config, &mint, &token_program_id, &ctx.accounts.allowed_mint)?;

    let (next_window_start, next_window_used) = check_and_record_inflow(
        now,
        deposit,
        config.max_channel_deposit,
        config.window_inflow_cap,
        config.window_duration_secs,
        config.window_started_at,
        config.window_inflow_used,
    )
    .ok_or(MarketplaceError::CircuitBreakerTripped)?;
    let fee_bps = config.fee_at(now);
    require!(fee_bps <= max_fee_bps, MarketplaceError::FeeAboveLimit);
    require_eq!(
        ctx.accounts.buyer_sequence.next,
        sequence,
        MarketplaceError::WrongSequence
    );
    let buyer = *ctx.accounts.buyer.address();
    require_token_destination(&ctx.accounts.buyer_tokens, &buyer, &mint, &token_program_id)?;

    config.window_started_at = next_window_start;
    config.window_inflow_used = next_window_used;

    let channel = &mut ctx.accounts.channel;
    channel.buyer = buyer;
    channel.provider = provider.provider;
    channel.mint = mint;
    channel.channel_id = channel_id;
    channel.manifest_hash = provider.manifest_hash;
    channel.deposit = deposit;
    channel.expires_at = expires_at;
    channel.fee_bps = fee_bps;
    channel.sequence = sequence;
    ctx.accounts.buyer_sequence.next = sequence
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;

    let before = ctx.accounts.channel_vault.amount();
    cpi_transfer_checked(
        &ctx.accounts.token_program,
        &mut ctx.accounts.buyer_tokens,
        &ctx.accounts.mint,
        &mut ctx.accounts.channel_vault,
        &ctx.accounts.buyer,
        &[],
        deposit,
    )?;
    let after = ctx.accounts.channel_vault.amount();
    require!(
        after.checked_sub(before) == Some(deposit),
        MarketplaceError::InvalidMint
    );
    Ok(())
}

/// Tops up an open channel's USD deposit and/or extends its deadline (rolling credit line).
/// Gated by active attestation, `!paused`, `!banned`, unchanged manifest, allowed mint, and
/// circuit breaker (`new_deposit - settled <= max_channel_deposit` and rolling inflow window).
pub(crate) fn top_up_channel(
    ctx: &mut Context<TopUpChannel>,
    additional_deposit: u64,
    new_expires_at: i64,
) -> Result<()> {
    let config = &mut ctx.accounts.config;
    let provider = &ctx.accounts.provider_record;
    let channel = &mut ctx.accounts.channel;
    let now = Clock::get()?.unix_timestamp;
    require!(!config.paused, MarketplaceError::Paused);
    require!(!provider.banned, MarketplaceError::ProviderBanned);
    require!(
        is_current_attestation(
            provider.verifier_epoch,
            config.verifier_epoch,
            provider.expires_at,
            now,
        ),
        MarketplaceError::AttestationRequired
    );
    require!(
        provider.manifest_hash == channel.manifest_hash,
        MarketplaceError::WrongManifest
    );
    require!(
        is_valid_top_up_deadline(now, channel.expires_at, new_expires_at, MAX_CHANNEL_SECONDS),
        MarketplaceError::InvalidDeadline
    );
    require!(
        additional_deposit > 0 || new_expires_at > channel.expires_at,
        MarketplaceError::InvalidValue
    );
    validate_usd_mint(&ctx.accounts.mint, &ctx.accounts.token_program)?;
    let mint = channel.mint;
    let token_program_id = *ctx.accounts.token_program.address();
    require_allowed_mint(config, &mint, &token_program_id, &ctx.accounts.allowed_mint)?;

    let (new_deposit, next_window_start, next_window_used) = check_and_record_top_up(
        now,
        channel.deposit,
        channel.settled,
        additional_deposit,
        config.max_channel_deposit,
        config.window_inflow_cap,
        config.window_duration_secs,
        config.window_started_at,
        config.window_inflow_used,
    )
    .ok_or(MarketplaceError::CircuitBreakerTripped)?;

    let buyer = channel.buyer;
    if additional_deposit > 0 {
        require_token_destination(&ctx.accounts.buyer_tokens, &buyer, &mint, &token_program_id)?;
        let before = ctx.accounts.channel_vault.amount();
        cpi_transfer_checked(
            &ctx.accounts.token_program,
            &mut ctx.accounts.buyer_tokens,
            &ctx.accounts.mint,
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.buyer,
            &[],
            additional_deposit,
        )?;
        let after = ctx.accounts.channel_vault.amount();
        require!(
            after.checked_sub(before) == Some(additional_deposit),
            MarketplaceError::InvalidMint
        );
    }

    config.window_started_at = next_window_start;
    config.window_inflow_used = next_window_used;
    channel.deposit = new_deposit;
    channel.expires_at = new_expires_at;

    let mut event = anchor_lang::FixedVec::<u8, { 8 + ChannelToppedUp::INIT_SPACE }>::new();
    emit!(
        ChannelToppedUp {
            buyer,
            provider: channel.provider,
            channel: *channel.address(),
            additional_deposit,
            new_deposit,
            new_expires_at,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn settle(ctx: &mut Context<Settle>, cumulative: u64) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let chain_genesis = ctx.accounts.governance.chain_genesis;
    let channel = &mut ctx.accounts.channel;
    require!(now < channel.expires_at, MarketplaceError::ChannelExpired);
    require!(
        is_valid_cumulative(channel.settled, cumulative, channel.deposit),
        MarketplaceError::InvalidCumulative
    );
    validate_voucher(
        &ctx.accounts.instructions,
        &chain_genesis,
        channel,
        cumulative,
    )?;
    let payout_owner = resolve_payout_owner(&ctx.accounts.provider_payout, &channel.provider)?;
    let token_program_id = *ctx.accounts.token_program.address();
    require_token_destination(
        &ctx.accounts.provider_tokens,
        &payout_owner,
        &channel.mint,
        &token_program_id,
    )?;

    let amounts = settlement_amounts(channel.settled, cumulative, channel.fee_bps)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    channel.settled = cumulative;
    // Only after every check and the money arithmetic: the count moves with the payout or not at all.
    ctx.accounts
        .provider_stats
        .record_settlement(channel.fee_bps, amounts.delta, amounts.fee, now);
    let buyer = channel.buyer;
    let provider = channel.provider;
    let sequence = channel.sequence.to_le_bytes();
    let bump = [ctx.bumps.channel];
    let seeds: &[&[u8]] = &[b"channel", buyer.as_ref(), &sequence, &bump];
    let signer = &[seeds];
    // Persist the balance update before using the channel as a read-only CPI signer.
    channel.release_borrow()?;
    cpi_transfer_checked(
        &ctx.accounts.token_program,
        &mut ctx.accounts.channel_vault,
        &ctx.accounts.mint,
        &mut ctx.accounts.provider_tokens,
        channel,
        signer,
        amounts.provider,
    )?;
    if amounts.fee != 0 {
        cpi_transfer_checked(
            &ctx.accounts.token_program,
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.fee_vault,
            channel,
            signer,
            amounts.fee,
        )?;
    }
    let mut event = anchor_lang::FixedVec::<u8, { 8 + ChannelSettled::INIT_SPACE }>::new();
    emit!(
        ChannelSettled {
            provider,
            channel: *channel.address(),
            cumulative,
            units: amounts.delta,
            fee_units: amounts.fee,
        },
        &mut event
    );
    Ok(())
}

/// Cooperative early close co-signed by both `buyer` and `provider`: settles any final
/// cumulative increment (honoring `ProviderPayout` and protocol fees), refunds all remaining
/// vault funds immediately to `buyer_tokens`, and closes both `channel_vault` and `channel`.
pub(crate) fn close_channel(ctx: &mut Context<CloseChannel>, cumulative: u64) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let channel = &mut ctx.accounts.channel;
    require!(now < channel.expires_at, MarketplaceError::ChannelExpired);
    require!(
        cumulative >= channel.settled && cumulative <= channel.deposit,
        MarketplaceError::InvalidCumulative
    );
    let payout_owner = resolve_payout_owner(&ctx.accounts.provider_payout, &channel.provider)?;
    let token_program_id = *ctx.accounts.token_program.address();
    require_token_destination(
        &ctx.accounts.provider_tokens,
        &payout_owner,
        &channel.mint,
        &token_program_id,
    )?;
    require_token_destination(
        &ctx.accounts.buyer_tokens,
        &channel.buyer,
        &channel.mint,
        &token_program_id,
    )?;

    let buyer = channel.buyer;
    let provider = channel.provider;
    let channel_addr = *channel.address();
    let sequence = channel.sequence.to_le_bytes();
    let bump = [ctx.bumps.channel];
    let seeds: &[&[u8]] = &[b"channel", buyer.as_ref(), &sequence, &bump];
    let signer = &[seeds];

    let settle_amounts = if cumulative > channel.settled {
        let amounts = settlement_amounts(channel.settled, cumulative, channel.fee_bps)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        channel.settled = cumulative;
        ctx.accounts.provider_stats.record_settlement(
            channel.fee_bps,
            amounts.delta,
            amounts.fee,
            now,
        );
        Some(amounts)
    } else {
        None
    };
    channel.release_borrow()?;

    if let Some(amounts) = settle_amounts {
        cpi_transfer_checked(
            &ctx.accounts.token_program,
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.provider_tokens,
            channel,
            signer,
            amounts.provider,
        )?;
        if amounts.fee != 0 {
            cpi_transfer_checked(
                &ctx.accounts.token_program,
                &mut ctx.accounts.channel_vault,
                &ctx.accounts.mint,
                &mut ctx.accounts.fee_vault,
                channel,
                signer,
                amounts.fee,
            )?;
        }
        let mut settle_evt = anchor_lang::FixedVec::<u8, { 8 + ChannelSettled::INIT_SPACE }>::new();
        emit!(
            ChannelSettled {
                provider,
                channel: channel_addr,
                cumulative,
                units: amounts.delta,
                fee_units: amounts.fee,
            },
            &mut settle_evt
        );
    }

    let refunded = ctx.accounts.channel_vault.amount();
    if refunded != 0 {
        cpi_transfer_checked(
            &ctx.accounts.token_program,
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.buyer_tokens,
            channel,
            signer,
            refunded,
        )?;
    }
    cpi_close_account(
        &ctx.accounts.token_program,
        &mut ctx.accounts.channel_vault,
        &mut ctx.accounts.buyer,
        channel,
        signer,
    )?;

    let mut close_evt = anchor_lang::FixedVec::<u8, { 8 + ChannelClosed::INIT_SPACE }>::new();
    emit!(
        ChannelClosed {
            buyer,
            provider,
            channel: channel_addr,
            settled: cumulative,
            refunded,
        },
        &mut close_evt
    );
    Ok(())
}

pub(crate) fn reclaim(ctx: &mut Context<Reclaim>) -> Result<()> {
    let channel = &mut ctx.accounts.channel;
    require!(
        can_reclaim_channel(
            channel.settled,
            channel.deposit,
            Clock::get()?.unix_timestamp,
            channel.expires_at,
        ),
        MarketplaceError::ChannelStillOpen
    );
    let token_program_id = *ctx.accounts.token_program.address();
    require_token_destination(
        &ctx.accounts.buyer_tokens,
        &channel.buyer,
        &channel.mint,
        &token_program_id,
    )?;

    let buyer = channel.buyer;
    let sequence = channel.sequence.to_le_bytes();
    let bump = [ctx.bumps.channel];
    let seeds: &[&[u8]] = &[b"channel", buyer.as_ref(), &sequence, &bump];
    let signer = &[seeds];
    channel.release_borrow()?;
    // Sweep unsolicited deposits with the remainder so dust cannot keep the vault open.
    let amount = ctx.accounts.channel_vault.amount();
    if amount != 0 {
        cpi_transfer_checked(
            &ctx.accounts.token_program,
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.buyer_tokens,
            channel,
            signer,
            amount,
        )?;
    }
    cpi_close_account(
        &ctx.accounts.token_program,
        &mut ctx.accounts.channel_vault,
        &mut ctx.accounts.buyer,
        channel,
        signer,
    )
}

pub(crate) fn require_token_destination(
    account: &InterfaceAccount<TokenAccount>,
    owner: &Address,
    mint: &Address,
    token_program: &Address,
) -> Result<()> {
    let view: &AccountView = account.as_ref();
    require!(
        view.owned_by(token_program),
        MarketplaceError::InvalidTokenAccount
    );
    let associated = get_associated_token_address_with_program_id(owner, mint, token_program);
    require!(
        *account.address() == associated && account.owner() == owner,
        MarketplaceError::InvalidTokenAccount
    );
    Ok(())
}

#[derive(Accounts)]
#[instruction(sequence: u64)]
pub struct OpenChannel {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mut)]
    pub buyer: Signer,
    #[account(init_if_needed, payer = buyer, space = 8 + BuyerSequence::INIT_SPACE, seeds = [b"buyer", buyer.address().as_ref()], bump)]
    pub buyer_sequence: BorshAccount<BuyerSequence>,
    #[account(seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(init, payer = buyer, space = 8 + Channel::INIT_SPACE, seeds = [b"channel", buyer.address().as_ref(), &sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, token::mint = mint, token::authority = buyer, token::token_program = token_program)]
    pub buyer_tokens: InterfaceAccount<TokenAccount>,
    #[account(init, payer = buyer, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel, token::token_program = token_program)]
    pub channel_vault: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
    pub system_program: Program<System>,
    /// CHECK: Verified in `require_allowed_mint` as deterministic PDA `[b"mint", mint]`.
    pub allowed_mint: UncheckedAccount,
}

#[derive(Accounts)]
pub struct TopUpChannel {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mut, address = channel.buyer @ MarketplaceError::Unauthorized)]
    pub buyer: Signer,
    #[account(seeds = [b"provider", channel.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(mut, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(address = channel.mint, mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, token::mint = mint, token::authority = buyer, token::token_program = token_program)]
    pub buyer_tokens: InterfaceAccount<TokenAccount>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel, token::token_program = token_program)]
    pub channel_vault: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
    /// CHECK: Verified in `require_allowed_mint` as deterministic PDA `[b"mint", mint]`.
    pub allowed_mint: UncheckedAccount,
}

#[derive(Accounts)]
pub struct Settle {
    #[account(mut, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(address = channel.mint, mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel, token::token_program = token_program)]
    pub channel_vault: InterfaceAccount<TokenAccount>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub provider_tokens: InterfaceAccount<TokenAccount>,
    #[account(mut, seeds = [b"fees", channel.mint.as_ref()], bump, token::mint = mint, token::token_program = token_program)]
    pub fee_vault: InterfaceAccount<TokenAccount>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub token_program: Interface<TokenInterface>,
    #[account(mut, seeds = [b"stats", channel.provider.as_ref()], bump)]
    pub provider_stats: BorshAccount<ProviderStats>,
    #[account(seeds = [b"governance"], bump)]
    pub governance: BorshAccount<GovernanceQueue>,
    /// CHECK: Verified in `resolve_payout_owner` as deterministic PDA `[b"payout", channel.provider]`.
    pub provider_payout: UncheckedAccount,
}

#[derive(Accounts)]
pub struct CloseChannel {
    #[account(mut, close = buyer, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(mut, address = channel.buyer @ MarketplaceError::Unauthorized)]
    pub buyer: Signer,
    #[account(address = channel.provider @ MarketplaceError::Unauthorized)]
    pub provider: Signer,
    #[account(address = channel.mint, mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel, token::token_program = token_program)]
    pub channel_vault: InterfaceAccount<TokenAccount>,
    #[account(mut, token::mint = mint, token::authority = buyer, token::token_program = token_program)]
    pub buyer_tokens: InterfaceAccount<TokenAccount>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub provider_tokens: InterfaceAccount<TokenAccount>,
    #[account(mut, seeds = [b"fees", channel.mint.as_ref()], bump, token::mint = mint, token::token_program = token_program)]
    pub fee_vault: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
    #[account(mut, seeds = [b"stats", channel.provider.as_ref()], bump)]
    pub provider_stats: BorshAccount<ProviderStats>,
    /// CHECK: Verified in `resolve_payout_owner` as deterministic PDA `[b"payout", channel.provider]`.
    pub provider_payout: UncheckedAccount,
}

#[derive(Accounts)]
pub struct Reclaim {
    #[account(mut, close = buyer, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(address = channel.mint, mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel, token::token_program = token_program)]
    pub channel_vault: InterfaceAccount<TokenAccount>,
    #[account(mut, address = channel.buyer)]
    pub buyer: SystemAccount,
    #[account(mut, token::mint = mint, token::authority = buyer, token::token_program = token_program)]
    pub buyer_tokens: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
}
