use anchor_lang::prelude::*;

use super::governance::require_cpi_invocation;
use crate::{
    events::{LabelCleared, LabelDefined, LabelGranted, ProviderInfoSet},
    rules::{
        is_current_grant, is_jurisdiction, is_label_name, is_meaning, is_text, is_valid_deadline,
        is_website,
    },
    state::{Grant, LabelDef, ProviderTrust, LABEL_MEANING_LEN, LABEL_NAME_LEN, MAX_LABELS},
    Config, MarketplaceError, Provider,
};

const MAX_LABEL_SECONDS: i64 = 400 * 24 * 60 * 60;

pub(crate) fn define_label(
    ctx: &mut Context<DefineLabel>,
    name: [u8; LABEL_NAME_LEN],
    meaning: [u8; LABEL_MEANING_LEN],
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    // `label_def` was created before this runs, at the address of these 16 padded bytes.
    // A name that fails the grammar fails the whole transaction, so no account survives it.
    require!(
        is_label_name(&name) && is_meaning(&meaning),
        MarketplaceError::InvalidText
    );
    let config = &mut ctx.accounts.config;
    let id = config.label_count;
    require!(
        usize::from(id) < MAX_LABELS,
        MarketplaceError::VocabularyFull
    );
    let label_def = &mut ctx.accounts.label_def;
    label_def.id = id;
    label_def.name = name;
    label_def.meaning = meaning;
    config.label_count = id.checked_add(1).ok_or(MarketplaceError::InvalidValue)?;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + LabelDefined::INIT_SPACE }>::new();
    emit!(LabelDefined { id, name, meaning }, &mut event);
    Ok(())
}

pub(crate) fn set_label(
    ctx: &mut Context<SetLabel>,
    label: u8,
    expires_at: i64,
    evidence_hash: [u8; 32],
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let config = &ctx.accounts.config;
    require_curator(config)?;
    require!(label < config.label_count, MarketplaceError::UnknownLabel);
    let now = Clock::get()?.unix_timestamp;
    require!(
        is_valid_deadline(now, expires_at, MAX_LABEL_SECONDS),
        MarketplaceError::InvalidDeadline
    );
    require!(evidence_hash != [0; 32], MarketplaceError::InvalidValue);

    let curator = *ctx.accounts.curator.address();
    let provider = ctx.accounts.provider_record.provider;
    let epoch = config.curator_epoch;
    let trust = &mut ctx.accounts.provider_trust;
    // Fresh from `init_if_needed` the record is zeroed. The address already proves the owner.
    trust.provider = provider;
    let slot = trust
        .slot_for_grant(label, epoch)
        .ok_or(MarketplaceError::LabelSlotsFull)?;
    trust.grants[slot] = Grant {
        label,
        expires_at,
        evidence_hash,
        granted_at: now,
        granted_by: curator,
        epoch,
    };
    let mut event = anchor_lang::FixedVec::<u8, { 8 + LabelGranted::INIT_SPACE }>::new();
    emit!(
        LabelGranted {
            provider,
            label,
            expires_at,
            evidence_hash,
            curator,
            epoch,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn clear_label(ctx: &mut Context<ClearLabel>, label: u8) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let config = &ctx.accounts.config;
    require_curator(config)?;
    let trust = &mut ctx.accounts.provider_trust;
    let slot = trust
        .slot_holding(label, config.curator_epoch)
        .ok_or(MarketplaceError::LabelNotGranted)?;
    trust.grants[slot] = Grant::default();
    let mut event = anchor_lang::FixedVec::<u8, { 8 + LabelCleared::INIT_SPACE }>::new();
    emit!(
        LabelCleared {
            provider: trust.provider,
            label,
            curator: *ctx.accounts.curator.address(),
        },
        &mut event
    );
    Ok(())
}

#[inline(never)]
pub(crate) fn set_provider_info(
    ctx: &mut Context<SetProviderInfo>,
    operator: [u8; 64],
    jurisdiction: [u8; 2],
    website: [u8; 96],
    note: [u8; 160],
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    require_curator(&ctx.accounts.config)?;
    require!(
        is_text(&operator)
            && is_jurisdiction(&jurisdiction)
            && is_website(&website)
            && is_text(&note),
        MarketplaceError::InvalidText
    );
    let curator = *ctx.accounts.curator.address();
    let provider = ctx.accounts.provider_record.provider;
    let trust = &mut ctx.accounts.provider_trust;
    trust.provider = provider;
    trust.info.operator = operator;
    trust.info.jurisdiction = jurisdiction;
    trust.info.website = website;
    trust.info.note = note;
    trust.info_set_at = Clock::get()?.unix_timestamp;
    trust.info_set_by = curator;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + ProviderInfoSet::INIT_SPACE }>::new();
    emit!(ProviderInfoSet { provider, curator }, &mut event);
    Ok(())
}

pub(crate) fn require_label(ctx: &mut Context<RequireLabel>, label: u8) -> Result<()> {
    let config = &ctx.accounts.config;
    let now = Clock::get()?.unix_timestamp;
    require!(
        ctx.accounts.provider_trust.grants.iter().any(|grant| {
            grant.label == label
                && is_current_grant(
                    config.curator.as_array(),
                    grant.epoch,
                    config.curator_epoch,
                    grant.expires_at,
                    now,
                )
        }),
        MarketplaceError::LabelRequired
    );
    Ok(())
}

/// The curator signer is pinned to `config.curator`, and the cleared value is the all-zero
/// address, so a cleared curator must be refused here rather than left to that address.
fn require_curator(config: &Config) -> Result<()> {
    require!(
        config.curator != Address::default(),
        MarketplaceError::Unauthorized
    );
    Ok(())
}

#[derive(Accounts)]
#[instruction(name: [u8; LABEL_NAME_LEN])]
pub struct DefineLabel {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(address = config.admin @ MarketplaceError::Unauthorized)]
    pub admin: Signer,
    #[account(mut)]
    pub payer: Signer,
    #[account(init, payer = payer, space = 8 + LabelDef::INIT_SPACE, seeds = [b"label", &name], bump)]
    pub label_def: BorshAccount<LabelDef>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct SetLabel {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(address = config.curator @ MarketplaceError::Unauthorized)]
    pub curator: Signer,
    #[account(mut)]
    pub payer: Signer,
    #[account(seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(init_if_needed, payer = payer, space = 8 + ProviderTrust::INIT_SPACE, seeds = [b"trust", provider_record.provider.as_ref()], bump)]
    pub provider_trust: BorshAccount<ProviderTrust>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct ClearLabel {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(address = config.curator @ MarketplaceError::Unauthorized)]
    pub curator: Signer,
    #[account(mut, seeds = [b"trust", provider_trust.provider.as_ref()], bump)]
    pub provider_trust: BorshAccount<ProviderTrust>,
    pub instructions: Sysvar<SysvarInstructions>,
}

#[derive(Accounts)]
pub struct SetProviderInfo {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(address = config.curator @ MarketplaceError::Unauthorized)]
    pub curator: Signer,
    #[account(mut)]
    pub payer: Signer,
    #[account(seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(init_if_needed, payer = payer, space = 8 + ProviderTrust::INIT_SPACE, seeds = [b"trust", provider_record.provider.as_ref()], bump)]
    pub provider_trust: BorshAccount<ProviderTrust>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct RequireLabel {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(seeds = [b"provider", provider_record.provider.as_ref()], bump)]
    pub provider_record: BorshAccount<Provider>,
    #[account(seeds = [b"trust", provider_record.provider.as_ref()], bump)]
    pub provider_trust: BorshAccount<ProviderTrust>,
}
