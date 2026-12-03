use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::get_associated_token_address,
    token::{self, Mint, TokenAccount, TokenCpiExt},
};

use crate::{
    rules::{
        can_reclaim_channel, check_and_record_inflow, is_current_attestation, is_valid_cumulative,
        is_valid_deadline, settlement_amounts,
    },
    voucher::validate_voucher,
    BuyerSequence, Channel, ChannelSettled, Config, GovernanceQueue, MarketplaceError, Provider,
    ProviderStats, STABLECOIN_DECIMALS,
};

const MAX_CHANNEL_SECONDS: i64 = 7 * 24 * 60 * 60;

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
    require_token_destination(&ctx.accounts.buyer_tokens, &buyer, &config.mint)?;

    config.window_started_at = next_window_start;
    config.window_inflow_used = next_window_used;

    let channel = &mut ctx.accounts.channel;
    channel.buyer = buyer;
    channel.provider = provider.provider;
    channel.mint = config.mint;
    channel.channel_id = channel_id;
    channel.manifest_hash = provider.manifest_hash;
    channel.deposit = deposit;
    channel.expires_at = expires_at;
    channel.fee_bps = fee_bps;
    channel.sequence = sequence;
    ctx.accounts.buyer_sequence.next = sequence
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;

    ctx.accounts.token_program.transfer_checked(
        &mut ctx.accounts.buyer_tokens,
        &ctx.accounts.mint,
        &mut ctx.accounts.channel_vault,
        &ctx.accounts.buyer,
        &[],
        deposit,
        STABLECOIN_DECIMALS,
    )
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
    require_token_destination(
        &ctx.accounts.provider_tokens,
        &channel.provider,
        &channel.mint,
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
    ctx.accounts.token_program.transfer_checked(
        &mut ctx.accounts.channel_vault,
        &ctx.accounts.mint,
        &mut ctx.accounts.provider_tokens,
        channel,
        signer,
        amounts.provider,
        STABLECOIN_DECIMALS,
    )?;
    if amounts.fee != 0 {
        ctx.accounts.token_program.transfer_checked(
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.fee_vault,
            channel,
            signer,
            amounts.fee,
            STABLECOIN_DECIMALS,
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
    require_token_destination(&ctx.accounts.buyer_tokens, &channel.buyer, &channel.mint)?;

    let buyer = channel.buyer;
    let sequence = channel.sequence.to_le_bytes();
    let bump = [ctx.bumps.channel];
    let seeds: &[&[u8]] = &[b"channel", buyer.as_ref(), &sequence, &bump];
    let signer = &[seeds];
    channel.release_borrow()?;
    // Sweep unsolicited deposits with the remainder so dust cannot keep the vault open.
    let amount = ctx.accounts.channel_vault.amount();
    if amount != 0 {
        ctx.accounts.token_program.transfer_checked(
            &mut ctx.accounts.channel_vault,
            &ctx.accounts.mint,
            &mut ctx.accounts.buyer_tokens,
            channel,
            signer,
            amount,
            STABLECOIN_DECIMALS,
        )?;
    }
    ctx.accounts.token_program.close_account(
        &mut ctx.accounts.channel_vault,
        &mut ctx.accounts.buyer,
        channel,
        signer,
    )
}

pub(crate) fn require_token_destination(
    account: &Account<TokenAccount>,
    owner: &Address,
    mint: &Address,
) -> Result<()> {
    let associated = get_associated_token_address(owner, mint);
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
    #[account(address = config.mint)]
    pub mint: Account<Mint>,
    #[account(mut, token::mint = mint, token::authority = buyer)]
    pub buyer_tokens: Account<TokenAccount>,
    #[account(init, payer = buyer, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel)]
    pub channel_vault: Account<TokenAccount>,
    pub token_program: Program<Token>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct Settle {
    #[account(mut, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(address = channel.mint)]
    pub mint: Account<Mint>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel)]
    pub channel_vault: Account<TokenAccount>,
    #[account(mut, token::mint = mint)]
    pub provider_tokens: Account<TokenAccount>,
    #[account(mut, seeds = [b"fees", channel.mint.as_ref()], bump, token::mint = mint)]
    pub fee_vault: Account<TokenAccount>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub token_program: Program<Token>,
    #[account(mut, seeds = [b"stats", channel.provider.as_ref()], bump)]
    pub provider_stats: BorshAccount<ProviderStats>,
    #[account(seeds = [b"governance"], bump)]
    pub governance: BorshAccount<GovernanceQueue>,
}

#[derive(Accounts)]
pub struct Reclaim {
    #[account(mut, close = buyer, seeds = [b"channel", channel.buyer.as_ref(), &channel.sequence.to_le_bytes()], bump)]
    pub channel: BorshAccount<Channel>,
    #[account(address = channel.mint)]
    pub mint: Account<Mint>,
    #[account(mut, seeds = [b"vault", channel.address().as_ref()], bump, token::mint = mint, token::authority = channel)]
    pub channel_vault: Account<TokenAccount>,
    #[account(mut, address = channel.buyer)]
    pub buyer: SystemAccount,
    #[account(mut, token::mint = mint, token::authority = buyer)]
    pub buyer_tokens: Account<TokenAccount>,
    pub token_program: Program<Token>,
}
