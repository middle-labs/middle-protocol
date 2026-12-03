use anchor_lang::pinocchio::Resize;
use anchor_lang::prelude::*;
use anchor_lang::{AccountDeserialize, BORSH_CONFIG};

use crate::{
    events::{PqActionApproved, PqGuardInitialized, PqRootRotated},
    instructions::governance::require_cpi_invocation,
    pq_guard::{
        expected_proof_len, is_approval_valid, is_leaf_used, is_valid_tree_height, mark_leaf_used,
        pq_action_hash, verify_wots_merkle_proof, ACTION_ROTATE_PQ_ROOT, PQ_APPROVAL_TTL_SECONDS,
        PQ_BITMAP_BYTES, PQ_GUARD_VERSION, PQ_MAX_CHUNK_BYTES, PQ_PROOF_HEADER_LEN, PQ_PROOF_MAGIC,
    },
    state::{Config, GovernanceQueue, PqGuard},
    MarketplaceError, ID,
};

fn write_u16_le(dst: &mut [u8], offset: usize, value: u16) {
    dst[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn read_u16_le(src: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([src[offset], src[offset + 1]])
}

/// Enforces on-chain WOTS+/XMSS post-quantum approval whenever `config.pq_guard_enabled` is true.
///
/// Once `init_pq_guard` has enabled the guard, callers cannot omit or spoof `PqGuard`:
/// `remaining_accounts[0]` MUST be the canonical writable `PqGuard` PDA (`seeds = [b"pq_guard"]`)
/// holding an unexpired approval for `pq_action_hash(ID, action_kind, guard.action_nonce, payload_parts)`.
/// Approval is atomically consumed and `action_nonce` incremented on success.
#[inline(never)]
pub(crate) fn consume_pq_approval_if_enabled(
    pq_guard_enabled: bool,
    remaining_accounts: &[AccountView],
    action_kind: u8,
    payload_parts: &[&[u8]],
) -> Result<()> {
    if !pq_guard_enabled {
        return Ok(());
    }
    let guard_view: AccountView = *remaining_accounts
        .first()
        .ok_or(MarketplaceError::PqApprovalRequired)?;
    let (expected_pda, _) = find_program_address(&[b"pq_guard"], &ID);
    require!(
        *guard_view.address() == expected_pda
            && guard_view.owned_by(&ID)
            && guard_view.is_writable(),
        MarketplaceError::PqApprovalRequired
    );

    let mut guard: PqGuard = {
        let data = guard_view.try_borrow()?;
        let mut slice: &[u8] = &data;
        PqGuard::try_deserialize(&mut slice).map_err(|_| MarketplaceError::PqApprovalRequired)?
    };

    let now = Clock::get()?.unix_timestamp;
    require!(
        guard.chain_genesis != [0u8; 32],
        MarketplaceError::PqApprovalRequired
    );
    let expected_hash = pq_action_hash(
        &guard.chain_genesis,
        ID.as_array(),
        action_kind,
        guard.action_nonce,
        payload_parts,
    );
    require!(
        is_approval_valid(
            guard.enabled,
            &guard.approved_action_hash,
            guard.approved_expires_at,
            &expected_hash,
            now,
        ),
        MarketplaceError::PqApprovalRequired
    );

    guard.approved_action_hash = [0u8; 32];
    guard.approved_expires_at = 0;
    guard.action_nonce = guard
        .action_nonce
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;

    let mut guard_view = guard_view;
    let mut data = guard_view.try_borrow_mut()?;
    let mut writer: &mut [u8] = &mut data[8..];
    anchor_lang::wincode::config::serialize_into(&mut writer, &guard, BORSH_CONFIG)
        .map_err(|_| MarketplaceError::InvalidValue)?;
    Ok(())
}

/// Initializes the on-chain RFC 8391 256-bit WOTS+/XMSS post-quantum governance guard
/// and irreversibly sets `config.pq_guard_enabled = true`.
pub(crate) fn init_pq_guard(
    ctx: &mut Context<InitPqGuard>,
    merkle_root: [u8; 32],
    pub_seed: [u8; 32],
    tree_height: u8,
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let config = &mut ctx.accounts.config;
    let authority = *ctx.accounts.authority.address();
    require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
    require!(
        is_valid_tree_height(tree_height),
        MarketplaceError::InvalidValue
    );
    require!(merkle_root != [0u8; 32], MarketplaceError::InvalidValue);
    require!(pub_seed != [0u8; 32], MarketplaceError::InvalidValue);
    let chain_genesis = ctx.accounts.governance.chain_genesis;
    require!(chain_genesis != [0u8; 32], MarketplaceError::InvalidValue);

    let guard = &mut ctx.accounts.pq_guard;
    guard.version = PQ_GUARD_VERSION;
    guard.enabled = true;
    guard.tree_height = tree_height;
    guard.epoch = 1;
    guard.action_nonce = 1;
    guard.merkle_root = merkle_root;
    guard.pub_seed = pub_seed;
    guard.used_bitmap = [0u8; PQ_BITMAP_BYTES];
    guard.approved_action_hash = [0u8; 32];
    guard.approved_expires_at = 0;
    guard.chain_genesis = chain_genesis;

    config.pq_guard_enabled = true;

    let mut event = anchor_lang::FixedVec::<u8, { 8 + PqGuardInitialized::INIT_SPACE }>::new();
    emit!(
        PqGuardInitialized {
            merkle_root,
            pub_seed,
            tree_height,
            authority,
        },
        &mut event
    );
    Ok(())
}

/// Opens a refundable temporary `PqProofBuffer` PDA for uploading a 256-bit WOTS+/XMSS proof
/// across multiple small Solana transactions (< 1,232 bytes each).
pub(crate) fn init_pq_proof(
    ctx: &mut Context<InitPqProof>,
    action_hash: [u8; 32],
    leaf_index: u16,
) -> Result<()> {
    let guard = &ctx.accounts.pq_guard;
    require!(guard.enabled, MarketplaceError::PqApprovalRequired);
    require!(action_hash != [0u8; 32], MarketplaceError::InvalidValue);
    let used = is_leaf_used(&guard.used_bitmap, leaf_index, guard.tree_height)
        .ok_or(MarketplaceError::InvalidValue)?;
    require!(!used, MarketplaceError::PqLeafAlreadyUsed);

    let total_len = expected_proof_len(guard.tree_height).ok_or(MarketplaceError::InvalidValue)?;
    let space = PQ_PROOF_HEADER_LEN + total_len as usize;

    let payer_addr = *ctx.accounts.payer.address();
    let (expected_pda, bump) = find_program_address(&[b"pq_proof", payer_addr.as_ref()], &ID);
    let mut buf_view: AccountView = *ctx.accounts.proof_buffer.as_ref();
    require_keys_eq!(
        *buf_view.address(),
        expected_pda,
        MarketplaceError::InvalidValue
    );
    require!(buf_view.data_len() == 0, MarketplaceError::InvalidValue);

    let bump_slice = [bump];
    let seeds: &[&[u8]] = &[b"pq_proof", payer_addr.as_ref(), &bump_slice];
    create_account_signed(ctx.accounts.payer.as_ref(), &buf_view, space, &ID, seeds)?;

    let mut data = buf_view.try_borrow_mut()?;
    data[0..8].copy_from_slice(&PQ_PROOF_MAGIC);
    data[8..40].copy_from_slice(payer_addr.as_ref());
    data[40..72].copy_from_slice(&action_hash);
    write_u16_le(&mut data, 72, leaf_index);
    write_u16_le(&mut data, 74, total_len);
    write_u16_le(&mut data, 76, 0);
    Ok(())
}

/// Appends the next sequential chunk of the WOTS+/XMSS proof to `PqProofBuffer`.
pub(crate) fn append_pq_proof_chunk(
    ctx: &mut Context<AppendPqProofChunk>,
    offset: u16,
    chunk: Vec<u8>,
) -> Result<()> {
    require!(
        !chunk.is_empty() && chunk.len() <= PQ_MAX_CHUNK_BYTES,
        MarketplaceError::InvalidValue
    );
    let payer_addr = *ctx.accounts.payer.address();
    let (expected_pda, _) = find_program_address(&[b"pq_proof", payer_addr.as_ref()], &ID);
    let mut buf_view: AccountView = *ctx.accounts.proof_buffer.as_ref();
    require!(
        *buf_view.address() == expected_pda && buf_view.owned_by(&ID),
        MarketplaceError::Unauthorized
    );

    let mut data = buf_view.try_borrow_mut()?;
    require!(
        data.len() >= PQ_PROOF_HEADER_LEN
            && data[0..8] == PQ_PROOF_MAGIC
            && &data[8..40] == payer_addr.as_ref(),
        MarketplaceError::PqProofIncomplete
    );
    let total_len = read_u16_le(&data, 74) as usize;
    let written_len = read_u16_le(&data, 76) as usize;
    require!(
        data.len() == PQ_PROOF_HEADER_LEN + total_len,
        MarketplaceError::PqProofIncomplete
    );
    require!(
        offset as usize == written_len,
        MarketplaceError::InvalidValue
    );
    let next_written = written_len
        .checked_add(chunk.len())
        .ok_or(MarketplaceError::InvalidValue)?;
    require!(next_written <= total_len, MarketplaceError::InvalidValue);

    let start = PQ_PROOF_HEADER_LEN + written_len;
    data[start..start + chunk.len()].copy_from_slice(&chunk);
    write_u16_le(&mut data, 76, next_written as u16);
    Ok(())
}

/// Verifies the uploaded 256-bit WOTS+ signature + SHA-256 Merkle path against `PqGuard.merkle_root`,
/// marks the one-time leaf spent, records the time-bounded `approved_action_hash`, and closes the
/// proof buffer refunding 100% of rent to `payer`.
pub(crate) fn verify_pq_action(ctx: &mut Context<VerifyPqAction>) -> Result<()> {
    let payer_addr = *ctx.accounts.payer.address();
    let (expected_pda, _) = find_program_address(&[b"pq_proof", payer_addr.as_ref()], &ID);
    let mut buf_view: AccountView = *ctx.accounts.proof_buffer.as_ref();
    require!(
        *buf_view.address() == expected_pda && buf_view.owned_by(&ID),
        MarketplaceError::Unauthorized
    );

    let guard = &mut ctx.accounts.pq_guard;
    require!(guard.enabled, MarketplaceError::PqApprovalRequired);

    let (action_hash, leaf_index) = {
        let data = buf_view.try_borrow()?;
        require!(
            data.len() >= PQ_PROOF_HEADER_LEN
                && data[0..8] == PQ_PROOF_MAGIC
                && &data[8..40] == payer_addr.as_ref(),
            MarketplaceError::PqProofIncomplete
        );
        let mut action_hash = [0u8; 32];
        action_hash.copy_from_slice(&data[40..72]);
        let leaf_index = read_u16_le(&data, 72);
        let total_len = read_u16_le(&data, 74) as usize;
        let written_len = read_u16_le(&data, 76) as usize;
        require!(
            written_len == total_len && data.len() == PQ_PROOF_HEADER_LEN + total_len,
            MarketplaceError::PqProofIncomplete
        );

        let used = is_leaf_used(&guard.used_bitmap, leaf_index, guard.tree_height)
            .ok_or(MarketplaceError::InvalidValue)?;
        require!(!used, MarketplaceError::PqLeafAlreadyUsed);

        let proof_slice = &data[PQ_PROOF_HEADER_LEN..PQ_PROOF_HEADER_LEN + total_len];
        require!(
            verify_wots_merkle_proof(
                &guard.pub_seed,
                &guard.merkle_root,
                guard.tree_height,
                leaf_index,
                &action_hash,
                proof_slice,
            ),
            MarketplaceError::InvalidPqProof
        );
        (action_hash, leaf_index)
    };

    let tree_height = guard.tree_height;
    require!(
        mark_leaf_used(&mut guard.used_bitmap, leaf_index, tree_height),
        MarketplaceError::PqLeafAlreadyUsed
    );
    let now = Clock::get()?.unix_timestamp;
    let expires_at = now
        .checked_add(PQ_APPROVAL_TTL_SECONDS)
        .ok_or(MarketplaceError::InvalidValue)?;
    guard.approved_action_hash = action_hash;
    guard.approved_expires_at = expires_at;

    // Close temporary proof buffer and refund all lamports to `payer`.
    let lamports = buf_view.lamports();
    let mut payer_view: AccountView = *ctx.accounts.payer.as_ref();
    payer_view.set_lamports(
        payer_view
            .lamports()
            .checked_add(lamports)
            .ok_or(MarketplaceError::InvalidValue)?,
    );
    buf_view.set_lamports(0);
    {
        let mut data = buf_view.try_borrow_mut()?;
        data[0..PQ_PROOF_HEADER_LEN].fill(0);
    }
    buf_view.resize(0)?;
    unsafe {
        buf_view.assign(&anchor_lang::system_program::ID);
    }

    let mut event = anchor_lang::FixedVec::<u8, { 8 + PqActionApproved::INIT_SPACE }>::new();
    emit!(
        PqActionApproved {
            action_hash,
            leaf_index,
            epoch: guard.epoch,
            expires_at,
        },
        &mut event
    );
    Ok(())
}

/// Rotates the on-chain XMSS Merkle root to a fresh tree and resets `used_bitmap`.
/// Requires BOTH `Config.admin` CPI AND an active `PqGuard` approval signed by the current tree.
pub(crate) fn rotate_pq_root(
    ctx: &mut Context<RotatePqRoot>,
    new_merkle_root: [u8; 32],
    new_pub_seed: [u8; 32],
    new_tree_height: u8,
) -> Result<()> {
    require_cpi_invocation(&ctx.accounts.instructions)?;
    let config = &ctx.accounts.config;
    let authority = *ctx.accounts.authority.address();
    require_keys_eq!(authority, config.admin, MarketplaceError::Unauthorized);
    require!(
        is_valid_tree_height(new_tree_height),
        MarketplaceError::InvalidValue
    );
    require!(new_merkle_root != [0u8; 32], MarketplaceError::InvalidValue);
    require!(new_pub_seed != [0u8; 32], MarketplaceError::InvalidValue);

    let guard = &mut ctx.accounts.pq_guard;
    let now = Clock::get()?.unix_timestamp;
    require!(
        guard.chain_genesis != [0u8; 32],
        MarketplaceError::PqApprovalRequired
    );
    let height_b = [new_tree_height];
    let expected = pq_action_hash(
        &guard.chain_genesis,
        ID.as_array(),
        ACTION_ROTATE_PQ_ROOT,
        guard.action_nonce,
        &[&new_merkle_root, &new_pub_seed, &height_b],
    );
    require!(
        is_approval_valid(
            guard.enabled,
            &guard.approved_action_hash,
            guard.approved_expires_at,
            &expected,
            now,
        ),
        MarketplaceError::PqApprovalRequired
    );

    guard.merkle_root = new_merkle_root;
    guard.pub_seed = new_pub_seed;
    guard.tree_height = new_tree_height;
    guard.used_bitmap = [0u8; PQ_BITMAP_BYTES];
    guard.approved_action_hash = [0u8; 32];
    guard.approved_expires_at = 0;
    guard.epoch = guard
        .epoch
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;
    guard.action_nonce = guard
        .action_nonce
        .checked_add(1)
        .ok_or(MarketplaceError::InvalidValue)?;

    let mut event = anchor_lang::FixedVec::<u8, { 8 + PqRootRotated::INIT_SPACE }>::new();
    emit!(
        PqRootRotated {
            merkle_root: new_merkle_root,
            pub_seed: new_pub_seed,
            tree_height: new_tree_height,
            epoch: guard.epoch,
            authority,
        },
        &mut event
    );
    Ok(())
}

#[derive(Accounts)]
pub struct InitPqGuard {
    #[account(mut, seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(seeds = [b"governance"], bump)]
    pub governance: BorshAccount<GovernanceQueue>,
    #[account(init, payer = payer, space = 8 + PqGuard::INIT_SPACE, seeds = [b"pq_guard"], bump)]
    pub pq_guard: BorshAccount<PqGuard>,
    pub authority: Signer,
    #[account(mut)]
    pub payer: Signer,
    pub instructions: Sysvar<SysvarInstructions>,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct InitPqProof {
    #[account(seeds = [b"pq_guard"], bump)]
    pub pq_guard: BorshAccount<PqGuard>,
    /// CHECK: Canonical `["pq_proof", payer]` PDA allocated and initialized in this instruction.
    #[account(mut)]
    pub proof_buffer: UncheckedAccount,
    #[account(mut)]
    pub payer: Signer,
    pub system_program: Program<System>,
}

#[derive(Accounts)]
pub struct AppendPqProofChunk {
    /// CHECK: Canonical `["pq_proof", payer]` PDA validated by seeds, owner, and magic header.
    #[account(mut)]
    pub proof_buffer: UncheckedAccount,
    pub payer: Signer,
}

#[derive(Accounts)]
pub struct VerifyPqAction {
    #[account(mut, seeds = [b"pq_guard"], bump)]
    pub pq_guard: BorshAccount<PqGuard>,
    /// CHECK: Canonical `["pq_proof", payer]` PDA validated by seeds, owner, magic, and closed here.
    #[account(mut)]
    pub proof_buffer: UncheckedAccount,
    #[account(mut)]
    pub payer: Signer,
}

#[derive(Accounts)]
pub struct RotatePqRoot {
    #[account(seeds = [b"config"], bump)]
    pub config: BorshAccount<Config>,
    #[account(mut, seeds = [b"pq_guard"], bump)]
    pub pq_guard: BorshAccount<PqGuard>,
    pub authority: Signer,
    pub instructions: Sysvar<SysvarInstructions>,
}
