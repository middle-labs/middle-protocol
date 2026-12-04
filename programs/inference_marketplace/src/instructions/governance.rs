use anchor_lang::{address, prelude::*};
use anchor_spl::{
    mint, token,
    token_interface::{Mint, TokenAccount, TokenInterface},
};

use super::channels::{cpi_transfer_checked, require_token_destination, validate_usd_mint};
use super::pq::consume_pq_approval_if_enabled;
use crate::{
    events::{
        AdminChanged, AdminProposed, ChainGenesisSet, CircuitBreakerChanged, ConfigInitialized,
        CuratorChanged, FeeScheduled, FeesWithdrawn, GuardianChanged, MintEnabledChanged,
        MintRegistered, PausedChanged, TreasuryChanged, TreasuryProposed, VerifierChanged,
    },
    pq_guard::{
        ACTION_ACCEPT_ADMIN, ACTION_APPLY_TREASURY, ACTION_PROPOSE_ADMIN, ACTION_PROPOSE_TREASURY,
        ACTION_REGISTER_MINT, ACTION_SET_CIRCUIT_BREAKER, ACTION_SET_CURATOR, ACTION_SET_FEE,
        ACTION_SET_GUARDIAN, ACTION_SET_MINT_ENABLED, ACTION_SET_PAUSED, ACTION_SET_VERIFIER,
    },
    rules::{
        admin_accept_status, can_set_circuit_breaker, can_set_curator, can_set_restriction,
        is_valid_admin, is_valid_circuit_breaker, is_valid_curator, is_valid_guardian,
        is_valid_verifier, schedule_admin_window, schedule_fee, schedule_treasury_at,
        treasury_apply_status, AdminAcceptStatus, TreasuryApplyStatus, MAX_FEE_BPS,
    },
    state::{AllowedMint, GovernanceQueue, CONFIG_VERSION},
    Config, MarketplaceError, ID,
};

const UPGRADEABLE_LOADER: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");

/// Enforces SDLC §3.2.1: privileged global-config instructions must arrive via CPI (e.g., Squads v4).
pub(crate) fn require_cpi_invocation(instructions: &SysvarInstructions) -> Result<()> {
    let current = instructions.get_instruction_relative(0)?;
    require_keys_neq!(*current.get_program_id(), ID, MarketplaceError::CpiRequired);
    Ok(())
}

/// Enforces SDLC §3.2.1: multisig-governed roles must be off-curve PDAs so no EOA can hold them.
pub(crate) fn require_off_curve(candidate: &Address) -> Result<()> {
    require!(!candidate.is_on_curve(), MarketplaceError::MultisigRequired);
    Ok(())
}

pub(crate) fn initialize(
    ctx: &mut Context<Initialize>,
    admin: Address,
    treasury: Address,
    guardian: Address,
    verifier: Address,
    fee_bps: u16,
    chain_genesis: [u8; 32],
) -> Result<()> {
    let upgrade_authority = *ctx.accounts.upgrade_authority.address();
    let data_view: &AccountView = ctx.accounts.program_data.as_ref();
    let (expected_program_data, _) = find_program_address(&[ID.as_ref()], &UPGRADEABLE_LOADER);
    require!(
        *data_view.address() == expected_program_data && data_view.owned_by(&UPGRADEABLE_LOADER),
        MarketplaceError::Unauthorized
    );
    let data = data_view.try_borrow()?;
    // Loader v3 ProgramData: bincode variant (u32), slot (u64), optional authority.
    require!(
        data.get(..4) == Some(&[3, 0, 0, 0])
            && data.get(12) == Some(&1)
            && data.get(13..45) == Some(upgrade_authority.as_ref()),
        MarketplaceError::Unauthorized
    );
    require_off_curve(&admin)?;
    require_off_curve(&guardian)?;
    require!(
        treasury != Address::default() && treasury != ID,
        MarketplaceError::InvalidValue
    );
    require!(
        is_valid_admin(
            admin.as_array(),
            guardian.as_array(),
            verifier.as_array(),
            &[0; 32],
        ),
        MarketplaceError::InvalidValue
    );
    require!(
        is_valid_guardian(
            guardian.as_array(),
            admin.as_array(),
            verifier.as_array(),
            &[0; 32],
        ),
        MarketplaceError::InvalidValue
    );
    require!(
        is_valid_verifier(
            verifier.as_array(),
            admin.as_array(),
            guardian.as_array(),
            &[0; 32],
        ),
        MarketplaceError::InvalidValue
    );
    require!(fee_bps <= MAX_FEE_BPS, MarketplaceError::InvalidFee);
    require!(chain_genesis != [0; 32], MarketplaceError::InvalidValue);
    validate_usd_mint(&ctx.accounts.mint, &ctx.accounts.token_program)?;

    let mint = *ctx.accounts.mint.address();
    let config = &mut ctx.accounts.config;
    config.version = CONFIG_VERSION;
    config.admin = admin;
    config.guardian = guardian;
    config.verifier = verifier;
    config.treasury = treasury;
    config.mint = mint;
    config.verifier_epoch = 1;
    config.fee_bps = fee_bps;
    config.curator = Address::default();
    config.curator_epoch = 1;
    config.label_count = 0;
    config.max_channel_deposit = 0;
    config.window_inflow_cap = 0;
    config.window_duration_secs = 0;
    config.window_started_at = 0;
    config.window_inflow_used = 0;
    config.pq_guard_enabled = false;
    config._reserved = [0; 15];

    let governance = &mut ctx.accounts.governance;
    governance.version = CONFIG_VERSION;
    governance.pending_admin = Address::default();
    governance.admin_activates_at = 0;
    governance.admin_expires_at = 0;
    governance.pending_treasury = Address::default();
    governance.treasury_activates_at = 0;
    governance.chain_genesis = chain_genesis;
    governance._reserved = [0; 32];

    let mut event = anchor_lang::FixedVec::<u8, { 8 + ConfigInitialized::INIT_SPACE }>::new();
    emit!(
        ConfigInitialized {
            admin,
            guardian,
            verifier,
            treasury,
            mint,
            fee_bps,
            upgrade_authority,
        },
        &mut event
    );
    Ok(())
}

/// Write-once migration setter for upgraded deployments whose `GovernanceQueue.chain_genesis`
/// was previously zeroed `_reserved`. Once non-zero, `chain_genesis` is permanently immutable.
pub(crate) fn set_chain_genesis(
    ctx: &mut Context<ManageProposal>,
    chain_genesis: [u8; 32],
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let config = &ctx.accounts.config;
    let governance = &mut ctx.accounts.governance;
    require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
    require!(
        governance.chain_genesis == [0; 32] && chain_genesis != [0; 32],
        MarketplaceError::InvalidValue
    );
    governance.chain_genesis = chain_genesis;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + ChainGenesisSet::INIT_SPACE }>::new();
    emit!(
        ChainGenesisSet {
            chain_genesis,
            authority,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn set_paused(ctx: &mut Context<Manage>, paused: bool) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require!(
            can_set_restriction(
                authority.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                paused,
            ),
            MarketplaceError::Unauthorized
        );
        config.pq_guard_enabled
    };
    if !paused {
        consume_pq_approval_if_enabled(
            pq_enabled,
            ctx.remaining_accounts(),
            ACTION_SET_PAUSED,
            &[&[0u8]],
        )?;
    }
    ctx.accounts.config.paused = paused;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + PausedChanged::INIT_SPACE }>::new();
    emit!(PausedChanged { paused, authority }, &mut event);
    Ok(())
}

pub(crate) fn set_fee(ctx: &mut Context<Manage>, fee_bps: u16) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        require!(fee_bps <= MAX_FEE_BPS, MarketplaceError::InvalidFee);
        config.pq_guard_enabled
    };
    let fee_le = fee_bps.to_le_bytes();
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_SET_FEE,
        &[&fee_le],
    )?;
    let config = &mut ctx.accounts.config;
    let now = Clock::get()?.unix_timestamp;
    let (current_fee_bps, pending_fee_bps, activates_at) = schedule_fee(
        now,
        config.fee_bps,
        config.pending_fee_bps,
        config.fee_activates_at,
        fee_bps,
    )
    .ok_or(MarketplaceError::InvalidValue)?;
    config.fee_bps = current_fee_bps;
    config.pending_fee_bps = pending_fee_bps;
    config.fee_activates_at = activates_at;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + FeeScheduled::INIT_SPACE }>::new();
    emit!(
        FeeScheduled {
            current_fee_bps,
            pending_fee_bps,
            activates_at,
            authority,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn set_verifier(ctx: &mut Context<Manage>, verifier: Address) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        require!(
            is_valid_verifier(
                verifier.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                config.curator.as_array(),
            ),
            MarketplaceError::InvalidValue
        );
        config.pq_guard_enabled
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_SET_VERIFIER,
        &[verifier.as_ref()],
    )?;
    let config = &mut ctx.accounts.config;
    config.verifier = verifier;
    config.verifier_epoch = config
        .verifier_epoch
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + VerifierChanged::INIT_SPACE }>::new();
    emit!(
        VerifierChanged {
            verifier,
            verifier_epoch: config.verifier_epoch,
            authority,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn set_curator(
    ctx: &mut Context<Manage>,
    curator: Address,
    void_grants: bool,
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let (pq_enabled, is_admin) = {
        let config = &ctx.accounts.config;
        require!(
            can_set_curator(
                authority.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                curator == Address::default(),
                void_grants,
            ),
            MarketplaceError::Unauthorized
        );
        if curator != Address::default() {
            require_off_curve(&curator)?;
        }
        require!(
            is_valid_curator(
                curator.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                config.verifier.as_array(),
            ),
            MarketplaceError::InvalidValue
        );
        (config.pq_guard_enabled, authority == config.admin)
    };
    if is_admin {
        let void_b = [u8::from(void_grants)];
        consume_pq_approval_if_enabled(
            pq_enabled,
            ctx.remaining_accounts(),
            ACTION_SET_CURATOR,
            &[curator.as_ref(), &void_b],
        )?;
    }
    let config = &mut ctx.accounts.config;
    config.curator = curator;
    if void_grants {
        config.curator_epoch = config
            .curator_epoch
            .checked_add(1)
            .ok_or(MarketplaceError::InvalidValue)?;
    }
    let mut event = anchor_lang::FixedVec::<u8, { 8 + CuratorChanged::INIT_SPACE }>::new();
    emit!(
        CuratorChanged {
            curator,
            curator_epoch: config.curator_epoch,
            authority,
        },
        &mut event
    );
    Ok(())
}

pub(crate) fn set_guardian(ctx: &mut Context<Manage>, guardian: Address) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        require_off_curve(&guardian)?;
        require!(
            is_valid_guardian(
                guardian.as_array(),
                config.admin.as_array(),
                config.verifier.as_array(),
                config.curator.as_array(),
            ),
            MarketplaceError::InvalidValue
        );
        config.pq_guard_enabled
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_SET_GUARDIAN,
        &[guardian.as_ref()],
    )?;
    let config = &mut ctx.accounts.config;
    config.guardian = guardian;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + GuardianChanged::INIT_SPACE }>::new();
    emit!(
        GuardianChanged {
            guardian,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Schedules a treasury change after a 24h timelock, or cancels when given the zero address.
pub(crate) fn propose_treasury(ctx: &mut Context<ManageProposal>, treasury: Address) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let (pq_enabled, activates_at) = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        let activates_at = if treasury == Address::default() {
            0
        } else {
            require!(treasury != ID, MarketplaceError::InvalidValue);
            let now = Clock::get()?.unix_timestamp;
            schedule_treasury_at(now).ok_or(MarketplaceError::InvalidValue)?
        };
        (config.pq_guard_enabled, activates_at)
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_PROPOSE_TREASURY,
        &[treasury.as_ref()],
    )?;
    let governance = &mut ctx.accounts.governance;
    governance.pending_treasury = treasury;
    governance.treasury_activates_at = activates_at;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + TreasuryProposed::INIT_SPACE }>::new();
    emit!(
        TreasuryProposed {
            pending_treasury: treasury,
            activates_at,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Activates a scheduled treasury change once its 24h timelock has elapsed.
pub(crate) fn apply_treasury(ctx: &mut Context<ManageProposal>) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let (pq_enabled, treasury) = {
        let config = &ctx.accounts.config;
        let governance = &ctx.accounts.governance;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        let now = Clock::get()?.unix_timestamp;
        match treasury_apply_status(
            now,
            governance.pending_treasury.as_array(),
            governance.treasury_activates_at,
        ) {
            TreasuryApplyStatus::Ready => {}
            TreasuryApplyStatus::NoPending => {
                return Err(MarketplaceError::NoPendingProposal.into());
            }
            TreasuryApplyStatus::TimelockActive => {
                return Err(MarketplaceError::TimelockActive.into());
            }
        }
        let treasury = governance.pending_treasury;
        require!(
            treasury != Address::default() && treasury != ID,
            MarketplaceError::InvalidValue
        );
        (config.pq_guard_enabled, treasury)
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_APPLY_TREASURY,
        &[treasury.as_ref()],
    )?;
    let config = &mut ctx.accounts.config;
    let governance = &mut ctx.accounts.governance;
    config.treasury = treasury;
    governance.pending_treasury = Address::default();
    governance.treasury_activates_at = 0;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + TreasuryChanged::INIT_SPACE }>::new();
    emit!(
        TreasuryChanged {
            treasury,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Names an off-curve successor admin subject to a 48h timelock and 7d acceptance window,
/// or cancels when given the zero address.
pub(crate) fn propose_admin(ctx: &mut Context<ManageProposal>, admin: Address) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let (pq_enabled, activates_at, expires_at) = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        let (activates_at, expires_at) = if admin == Address::default() {
            (0, 0)
        } else {
            require_off_curve(&admin)?;
            require!(
                is_valid_admin(
                    admin.as_array(),
                    config.guardian.as_array(),
                    config.verifier.as_array(),
                    config.curator.as_array(),
                ),
                MarketplaceError::InvalidValue
            );
            let now = Clock::get()?.unix_timestamp;
            schedule_admin_window(now).ok_or(MarketplaceError::InvalidValue)?
        };
        (config.pq_guard_enabled, activates_at, expires_at)
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_PROPOSE_ADMIN,
        &[admin.as_ref()],
    )?;
    let governance = &mut ctx.accounts.governance;
    governance.pending_admin = admin;
    governance.admin_activates_at = activates_at;
    governance.admin_expires_at = expires_at;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + AdminProposed::INIT_SPACE }>::new();
    emit!(
        AdminProposed {
            pending_admin: admin,
            activates_at,
            expires_at,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Promotes the pending admin once the 48h timelock has elapsed and before the 7d window expires.
/// The loader upgrade authority is a separate key held by the loader and does not move with this.
pub(crate) fn accept_admin(ctx: &mut Context<ManageProposal>) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let signer = *ctx.accounts.authority.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        let governance = &ctx.accounts.governance;
        let now = Clock::get()?.unix_timestamp;
        match admin_accept_status(
            now,
            governance.pending_admin.as_array(),
            signer.as_array(),
            governance.admin_activates_at,
            governance.admin_expires_at,
        ) {
            AdminAcceptStatus::Authorized => {}
            AdminAcceptStatus::Unauthorized => return Err(MarketplaceError::Unauthorized.into()),
            AdminAcceptStatus::TimelockActive => {
                return Err(MarketplaceError::TimelockActive.into());
            }
            AdminAcceptStatus::Expired => return Err(MarketplaceError::ProposalExpired.into()),
        }
        require_off_curve(&signer)?;
        // The other roles may have rotated since the proposal.
        require!(
            is_valid_admin(
                signer.as_array(),
                config.guardian.as_array(),
                config.verifier.as_array(),
                config.curator.as_array(),
            ),
            MarketplaceError::InvalidValue
        );
        config.pq_guard_enabled
    };
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_ACCEPT_ADMIN,
        &[signer.as_ref()],
    )?;
    let config = &mut ctx.accounts.config;
    let governance = &mut ctx.accounts.governance;
    let previous = config.admin;
    config.admin = signer;
    governance.pending_admin = Address::default();
    governance.admin_activates_at = 0;
    governance.admin_expires_at = 0;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + AdminChanged::INIT_SPACE }>::new();
    emit!(
        AdminChanged {
            admin: signer,
            previous,
        },
        &mut event
    );
    Ok(())
}

/// Configures the automatic `open_channel` circuit breaker (per-channel deposit cap and
/// rolling inflow ceiling). Admin may set any valid limits; Guardian may only tighten.
pub(crate) fn set_circuit_breaker(
    ctx: &mut Context<Manage>,
    max_channel_deposit: u64,
    window_inflow_cap: u64,
    window_duration_secs: i64,
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let (pq_enabled, is_admin) = {
        let config = &ctx.accounts.config;
        require!(
            is_valid_circuit_breaker(max_channel_deposit, window_inflow_cap, window_duration_secs),
            MarketplaceError::InvalidValue
        );
        require!(
            can_set_circuit_breaker(
                authority.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                config.max_channel_deposit,
                config.window_inflow_cap,
                config.window_duration_secs,
                max_channel_deposit,
                window_inflow_cap,
                window_duration_secs,
            ),
            MarketplaceError::Unauthorized
        );
        (config.pq_guard_enabled, authority == config.admin)
    };
    if is_admin {
        let max_le = max_channel_deposit.to_le_bytes();
        let cap_le = window_inflow_cap.to_le_bytes();
        let dur_le = window_duration_secs.to_le_bytes();
        consume_pq_approval_if_enabled(
            pq_enabled,
            ctx.remaining_accounts(),
            ACTION_SET_CIRCUIT_BREAKER,
            &[&max_le, &cap_le, &dur_le],
        )?;
    }
    let config = &mut ctx.accounts.config;
    let was_window_enabled = config.window_inflow_cap != 0;
    config.max_channel_deposit = max_channel_deposit;
    config.window_inflow_cap = window_inflow_cap;
    config.window_duration_secs = window_duration_secs;
    if window_inflow_cap == 0 {
        config.window_started_at = 0;
        config.window_inflow_used = 0;
    } else if !was_window_enabled {
        config.window_started_at = Clock::get()?.unix_timestamp;
        config.window_inflow_used = 0;
    }
    let mut event = anchor_lang::FixedVec::<u8, { 8 + CircuitBreakerChanged::INIT_SPACE }>::new();
    emit!(
        CircuitBreakerChanged {
            max_channel_deposit,
            window_inflow_cap,
            window_duration_secs,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Registers an additional 6-decimal USD-denominated SPL or Token-2022 mint (strictly safe
/// extensions only) and creates its protocol fee vault PDA. Admin-CPI only.
pub(crate) fn register_mint(ctx: &mut Context<RegisterMint>) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let mint = *ctx.accounts.mint.address();
    let token_program = *ctx.accounts.token_program.address();
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
        require_keys_neq!(mint, config.mint, MarketplaceError::InvalidValue);
        config.pq_guard_enabled
    };
    validate_usd_mint(&ctx.accounts.mint, &ctx.accounts.token_program)?;
    consume_pq_approval_if_enabled(
        pq_enabled,
        ctx.remaining_accounts(),
        ACTION_REGISTER_MINT,
        &[mint.as_ref(), token_program.as_ref()],
    )?;
    let record = &mut ctx.accounts.allowed_mint;
    record.mint = mint;
    record.token_program = token_program;
    record.enabled = true;
    record.created_at = Clock::get()?.unix_timestamp;
    record._reserved = [0; 16];
    let mut event = anchor_lang::FixedVec::<u8, { 8 + MintRegistered::INIT_SPACE }>::new();
    emit!(
        MintRegistered {
            mint,
            token_program,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Enables or disables a registered secondary USD mint for new deposits (`open_channel` /
/// `top_up_channel`). Existing channels in that mint may always still settle, close, and reclaim.
/// Admin may enable or disable; Guardian may only disable in an emergency.
pub(crate) fn set_mint_enabled(ctx: &mut Context<SetMintEnabled>, enabled: bool) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let authority = *ctx.accounts.authority.address();
    let mint = ctx.accounts.allowed_mint.mint;
    let pq_enabled = {
        let config = &ctx.accounts.config;
        require!(
            can_set_restriction(
                authority.as_array(),
                config.admin.as_array(),
                config.guardian.as_array(),
                !enabled,
            ),
            MarketplaceError::Unauthorized
        );
        config.pq_guard_enabled
    };
    if enabled {
        let flag = [u8::from(enabled)];
        consume_pq_approval_if_enabled(
            pq_enabled,
            ctx.remaining_accounts(),
            ACTION_SET_MINT_ENABLED,
            &[mint.as_ref(), &flag],
        )?;
    }
    ctx.accounts.allowed_mint.enabled = enabled;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + MintEnabledChanged::INIT_SPACE }>::new();
    emit!(
        MintEnabledChanged {
            mint,
            enabled,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Anyone may sweep any initialized fee vault to the treasury's canonical token account.
/// It is never gated on the pause flag, and a settlement never depends on it.
pub(crate) fn withdraw_fees(ctx: &mut Context<WithdrawFees>) -> Result<()> {
    let config = &ctx.accounts.config;
    let mint = *ctx.accounts.mint.address();
    let token_program_id = *ctx.accounts.token_program.address();
    require_token_destination(
        &ctx.accounts.treasury_tokens,
        &config.treasury,
        &mint,
        &token_program_id,
    )?;
    let amount = ctx.accounts.fee_vault.amount();
    if amount == 0 {
        return Ok(());
    }
    let treasury = config.treasury;
    let bump = [ctx.bumps.config];
    let seeds: &[&[u8]] = &[b"config", &bump];
    let signer = &[seeds];
    cpi_transfer_checked(
        &ctx.accounts.token_program,
        &mut ctx.accounts.fee_vault,
        &ctx.accounts.mint,
        &mut ctx.accounts.treasury_tokens,
        &ctx.accounts.config,
        signer,
        amount,
    )?;
    let mut event = anchor_lang::FixedVec::<u8, { 8 + FeesWithdrawn::INIT_SPACE }>::new();
    emit!(FeesWithdrawn { treasury, amount }, &mut event);
    Ok(())
}

#[derive(Accounts)]
pub struct Initialize {
    #[account(init, payer = upgrade_authority, space = 8 + Config::INIT_SPACE, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(init, payer = upgrade_authority, space = 8 + GovernanceQueue::INIT_SPACE, seeds = [b"governance"], bump)]
    pub governance: BorshAccount<GovernanceQueue>,
    #[account(mut)]
    pub upgrade_authority: Signer,
    /// CHECK: The handler validates the loader owner, the canonical address and the authority.
    pub program_data: UncheckedAccount,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(init, payer = upgrade_authority, seeds = [b"fees", mint.address().as_ref()], bump, token::mint = mint, token::authority = config, token::token_program = token_program)]
    pub fee_vault: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct Manage {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    pub authority: Signer,
    pub instructions: Sysvar<SysvarInstructions>,
}

#[derive(Accounts)]
pub struct ManageProposal {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mut, seeds = [b"governance"], bump)]
    pub governance: BorshAccount<GovernanceQueue>,
    pub authority: Signer,
    pub instructions: Sysvar<SysvarInstructions>,
}

#[derive(Accounts)]
pub struct RegisterMint {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    pub authority: Signer,
    #[account(mut)]
    pub payer: Signer,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(init, payer = payer, space = 8 + AllowedMint::INIT_SPACE, seeds = [b"mint", mint.address().as_ref()], bump)]
    pub allowed_mint: BorshAccount<AllowedMint>,
    #[account(init, payer = payer, seeds = [b"fees", mint.address().as_ref()], bump, token::mint = mint, token::authority = config, token::token_program = token_program)]
    pub fee_vault: InterfaceAccount<TokenAccount>,
    pub instructions: Sysvar<SysvarInstructions>,
    pub token_program: Interface<TokenInterface>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct SetMintEnabled {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    pub authority: Signer,
    #[account(mut, seeds = [b"mint", allowed_mint.mint.as_ref()], bump)]
    pub allowed_mint: BorshAccount<AllowedMint>,
    pub instructions: Sysvar<SysvarInstructions>,
}

#[derive(Accounts)]
pub struct WithdrawFees {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mint::token_program = token_program)]
    pub mint: InterfaceAccount<Mint>,
    #[account(mut, seeds = [b"fees", mint.address().as_ref()], bump, token::mint = mint, token::authority = config, token::token_program = token_program)]
    pub fee_vault: InterfaceAccount<TokenAccount>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub treasury_tokens: InterfaceAccount<TokenAccount>,
    pub token_program: Interface<TokenInterface>,
}
