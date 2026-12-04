use anchor_lang::prelude::*;

use super::governance::require_cpi_invocation;
use crate::{
    events::{ProviderBanChanged, ProviderPayoutSet},
    rules::{can_set_restriction, is_valid_deadline},
    Config, MarketplaceError, Provider, ProviderPayout, ProviderStats, ID,
};

const MAX_ATTESTATION_SECONDS: i64 = 24 * 60 * 60;

pub(crate) fn register_provider(
    ctx: &mut Context<RegisterProvider>,
    manifest_hash: [u8; 32],
) -> Result<()> {
    require!(manifest_hash != [0; 32], MarketplaceError::InvalidValue);
    let record = &mut ctx.accounts.provider_record;
    record.provider = *ctx.accounts.provider.address();
    record.manifest_hash = manifest_hash;
    record._reserved = [0; 16];
    let stats = &mut ctx.accounts.provider_stats;
    stats.provider = *ctx.accounts.provider.address();
    stats._reserved = [0; 32];
    Ok(())
}

pub(crate) fn set_provider_manifest(
    ctx: &mut Context<SetProviderManifest>,
    manifest_hash: [u8; 32],
) -> Result<()> {
    require!(manifest_hash != [0; 32], MarketplaceError::InvalidValue);
    let record = &mut ctx.accounts.provider_record;
    record.manifest_hash = manifest_hash;
    record.revoke_attestation();
    Ok(())
}

/// Designates (or updates) a provider's settlement payout owner (e.g., cold multisig vault or
/// upstream rolling-credit deposit address such as Lyber). Setting `payout_owner = provider`
/// resets payouts back to the provider's own ATA.
pub(crate) fn set_provider_payout(
    ctx: &mut Context<SetProviderPayout>,
    payout_owner: Address,
) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(
        payout_owner != Address::default() && payout_owner != ID && payout_owner != config.treasury,
        MarketplaceError::InvalidValue
    );
    let provider = *ctx.accounts.provider.address();
    let payout = &mut ctx.accounts.provider_payout;
    payout.provider = provider;
    payout.payout_owner = payout_owner;
    payout.updated_at = Clock::get()?.unix_timestamp;
    payout._reserved = [0; 16];
    let mut event = anchor_lang::FixedVec::<u8, { 8 + ProviderPayoutSet::INIT_SPACE }>::new();
    emit!(
        ProviderPayoutSet {
            provider,
            payout_owner,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn attest_provider(
    ctx: &mut Context<AttestProvider>,
    manifest_hash: [u8; 32],
    evidence_hash: [u8; 32],
    expires_at: i64,
) -> Result<()> {
    let config = &ctx.accounts.config;
    let record = &mut ctx.accounts.provider_record;
    require!(
        is_valid_deadline(
            Clock::get()?.unix_timestamp,
            expires_at,
            MAX_ATTESTATION_SECONDS
        ),
        MarketplaceError::InvalidDeadline
    );
    require!(!record.banned, MarketplaceError::ProviderBanned);
    require!(
        record.manifest_hash == manifest_hash,
        MarketplaceError::WrongManifest
    );
    require!(evidence_hash != [0; 32], MarketplaceError::InvalidValue);
    record.evidence_hash = evidence_hash;
    record.expires_at = expires_at;
    record.verifier_epoch = config.verifier_epoch;
    Ok(())
}

pub(crate) fn set_provider_banned(
    ctx: &mut Context<SetProviderBanned>,
    banned: bool,
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let config = &ctx.accounts.config;
    let authority = *ctx.accounts.authority.address();
    require!(
        can_set_restriction(
            authority.as_array(),
            config.admin.as_array(),
            config.guardian.as_array(),
            banned,
        ),
        MarketplaceError::Unauthorized
    );
    let record = &mut ctx.accounts.provider_record;
    let provider = record.provider;
    let was_banned = record.banned;
    record.banned = banned;
    if banned {
        record.revoke_attestation();
    }
    if banned && !was_banned {
        let now = Clock::get()?.unix_timestamp;
        ctx.accounts.provider_stats.record_ban(now);
    }
    let ban_count = ctx.accounts.provider_stats.ban_count;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + ProviderBanChanged::INIT_SPACE }>::new();
    emit!(
        ProviderBanChanged {
            provider,
            banned,
            ban_count,
            authority,
        },
        &mut event
    );
    Ok(())
}

#[derive(Accounts)]
pub struct RegisterProvider {
    #[account(mut)]
    pub provider: Signer,
    #[account(init, payer = provider, space = 8 + Provider::INIT_SPACE, seeds = [b"provider", provider.address().as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    pub system_program: Program<System>,
    #[account(init, payer = provider, space = 8 + ProviderStats::INIT_SPACE, seeds = [b"stats", provider.address().as_ref()], bump)]
    pub provider_stats: BorshAccount<ProviderStats>,
}

#[derive(Accounts)]
pub struct SetProviderManifest {
    pub provider: Signer,
    #[account(mut, seeds = [b"provider", provider.address().as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
}

#[derive(Accounts)]
pub struct SetProviderPayout {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mut)]
    pub provider: Signer,
    #[account(seeds = [b"provider", provider.address().as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(init_if_needed, payer = provider, space = 8 + ProviderPayout::INIT_SPACE, seeds = [b"payout", provider.address().as_ref()], bump)]
    pub provider_payout: BorshAccount<ProviderPayout>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct AttestProvider {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(address = config.verifier @ MarketplaceError::Unauthorized)]
    pub verifier: Signer,
    #[account(mut, seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
}

#[derive(Accounts)]
pub struct SetProviderBanned {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    pub authority: Signer,
    #[account(mut, seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(mut, seeds = [b"stats", provider_record.provider.as_ref()], bump)]
    pub provider_stats: BorshAccount<ProviderStats>,
    pub instructions: Sysvar<SysvarInstructions>,
}
