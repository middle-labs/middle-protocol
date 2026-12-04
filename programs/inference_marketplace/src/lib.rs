use anchor_lang::prelude::*;

mod errors;
mod events;
mod instructions;
#[cfg(kani)]
mod kani_proofs;
pub mod pq_guard;
mod rules;
mod state;
mod voucher;
mod voucher_format;

pub use errors::MarketplaceError;
pub use events::{
    AdminChanged, AdminProposed, ChainGenesisSet, ChannelClosed, ChannelSettled, ChannelToppedUp,
    CircuitBreakerChanged, ConfigInitialized, CuratorChanged, FeeScheduled, FeesWithdrawn,
    GuardianChanged, LabelCleared, LabelDefined, LabelGranted, MintEnabledChanged, MintRegistered,
    PausedChanged, PqActionApproved, PqGuardInitialized, PqRootRotated, ProviderBanChanged,
    ProviderInfoSet, ProviderPayoutSet, TreasuryChanged, TreasuryProposed, VerifierChanged,
};
pub use instructions::*;
pub use state::{
    AllowedMint, BuyerSequence, Channel, Config, GovernanceQueue, Grant, LabelDef, PqGuard,
    Provider, ProviderInfo, ProviderPayout, ProviderStats, ProviderTrust, CONFIG_VERSION,
    LABEL_MEANING_LEN, LABEL_NAME_LEN, MAX_GRANTS, MAX_LABELS,
};
pub use voucher::voucher_message;

declare_id!("6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP");

const STABLECOIN_DECIMALS: u8 = 6;

#[program]
pub mod inference_marketplace {
    use super::*;

    pub fn initialize(
        ctx: &mut Context<Initialize>,
        admin: Address,
        treasury: Address,
        guardian: Address,
        verifier: Address,
        fee_bps: u16,
        chain_genesis: [u8; 32],
    ) -> Result<()> {
        instructions::governance::initialize(
            ctx,
            admin,
            treasury,
            guardian,
            verifier,
            fee_bps,
            chain_genesis,
        )
    }

    pub fn set_chain_genesis(
        ctx: &mut Context<ManageProposal>,
        chain_genesis: [u8; 32],
    ) -> Result<()> {
        instructions::governance::set_chain_genesis(ctx, chain_genesis)
    }

    pub fn set_paused(ctx: &mut Context<Manage>, paused: bool) -> Result<()> {
        instructions::governance::set_paused(ctx, paused)
    }

    pub fn set_fee(ctx: &mut Context<Manage>, fee_bps: u16) -> Result<()> {
        instructions::governance::set_fee(ctx, fee_bps)
    }

    pub fn set_verifier(ctx: &mut Context<Manage>, verifier: Address) -> Result<()> {
        instructions::governance::set_verifier(ctx, verifier)
    }

    pub fn set_curator(
        ctx: &mut Context<Manage>,
        curator: Address,
        void_grants: bool,
    ) -> Result<()> {
        instructions::governance::set_curator(ctx, curator, void_grants)
    }

    pub fn set_guardian(ctx: &mut Context<Manage>, guardian: Address) -> Result<()> {
        instructions::governance::set_guardian(ctx, guardian)
    }

    pub fn propose_treasury(ctx: &mut Context<ManageProposal>, treasury: Address) -> Result<()> {
        instructions::governance::propose_treasury(ctx, treasury)
    }

    pub fn apply_treasury(ctx: &mut Context<ManageProposal>) -> Result<()> {
        instructions::governance::apply_treasury(ctx)
    }

    pub fn propose_admin(ctx: &mut Context<ManageProposal>, admin: Address) -> Result<()> {
        instructions::governance::propose_admin(ctx, admin)
    }

    pub fn accept_admin(ctx: &mut Context<ManageProposal>) -> Result<()> {
        instructions::governance::accept_admin(ctx)
    }

    pub fn set_circuit_breaker(
        ctx: &mut Context<Manage>,
        max_channel_deposit: u64,
        window_inflow_cap: u64,
        window_duration_secs: i64,
    ) -> Result<()> {
        instructions::governance::set_circuit_breaker(
            ctx,
            max_channel_deposit,
            window_inflow_cap,
            window_duration_secs,
        )
    }

    pub fn register_mint(ctx: &mut Context<RegisterMint>) -> Result<()> {
        instructions::governance::register_mint(ctx)
    }

    pub fn set_mint_enabled(ctx: &mut Context<SetMintEnabled>, enabled: bool) -> Result<()> {
        instructions::governance::set_mint_enabled(ctx, enabled)
    }

    pub fn withdraw_fees(ctx: &mut Context<WithdrawFees>) -> Result<()> {
        instructions::governance::withdraw_fees(ctx)
    }

    pub fn define_label(
        ctx: &mut Context<DefineLabel>,
        name: [u8; LABEL_NAME_LEN],
        meaning: [u8; LABEL_MEANING_LEN],
    ) -> Result<()> {
        instructions::trust::define_label(ctx, name, meaning)
    }

    pub fn register_provider(
        ctx: &mut Context<RegisterProvider>,
        manifest_hash: [u8; 32],
    ) -> Result<()> {
        instructions::providers::register_provider(ctx, manifest_hash)
    }

    pub fn set_provider_manifest(
        ctx: &mut Context<SetProviderManifest>,
        manifest_hash: [u8; 32],
    ) -> Result<()> {
        instructions::providers::set_provider_manifest(ctx, manifest_hash)
    }

    pub fn set_provider_payout(
        ctx: &mut Context<SetProviderPayout>,
        payout_owner: Address,
    ) -> Result<()> {
        instructions::providers::set_provider_payout(ctx, payout_owner)
    }

    pub fn attest_provider(
        ctx: &mut Context<AttestProvider>,
        manifest_hash: [u8; 32],
        evidence_hash: [u8; 32],
        expires_at: i64,
    ) -> Result<()> {
        instructions::providers::attest_provider(ctx, manifest_hash, evidence_hash, expires_at)
    }

    pub fn set_provider_banned(ctx: &mut Context<SetProviderBanned>, banned: bool) -> Result<()> {
        instructions::providers::set_provider_banned(ctx, banned)
    }

    pub fn set_label(
        ctx: &mut Context<SetLabel>,
        label: u8,
        expires_at: i64,
        evidence_hash: [u8; 32],
    ) -> Result<()> {
        instructions::trust::set_label(ctx, label, expires_at, evidence_hash)
    }

    pub fn clear_label(ctx: &mut Context<ClearLabel>, label: u8) -> Result<()> {
        instructions::trust::clear_label(ctx, label)
    }

    pub fn set_provider_info(
        ctx: &mut Context<SetProviderInfo>,
        operator: [u8; 64],
        jurisdiction: [u8; 2],
        website: [u8; 96],
        note: [u8; 160],
    ) -> Result<()> {
        instructions::trust::set_provider_info(ctx, operator, jurisdiction, website, note)
    }

    pub fn require_label(ctx: &mut Context<RequireLabel>, label: u8) -> Result<()> {
        instructions::trust::require_label(ctx, label)
    }

    pub fn open_channel(
        ctx: &mut Context<OpenChannel>,
        sequence: u64,
        channel_id: [u8; 32],
        deposit: u64,
        expires_at: i64,
        max_fee_bps: u16,
        expected_manifest_hash: [u8; 32],
    ) -> Result<()> {
        instructions::channels::open_channel(
            ctx,
            sequence,
            channel_id,
            deposit,
            expires_at,
            max_fee_bps,
            expected_manifest_hash,
        )
    }

    pub fn top_up_channel(
        ctx: &mut Context<TopUpChannel>,
        additional_deposit: u64,
        new_expires_at: i64,
    ) -> Result<()> {
        instructions::channels::top_up_channel(ctx, additional_deposit, new_expires_at)
    }

    pub fn settle(ctx: &mut Context<Settle>, cumulative: u64) -> Result<()> {
        instructions::channels::settle(ctx, cumulative)
    }

    pub fn close_channel(ctx: &mut Context<CloseChannel>, cumulative: u64) -> Result<()> {
        instructions::channels::close_channel(ctx, cumulative)
    }

    pub fn reclaim(ctx: &mut Context<Reclaim>) -> Result<()> {
        instructions::channels::reclaim(ctx)
    }

    pub fn init_pq_guard(
        ctx: &mut Context<InitPqGuard>,
        merkle_root: [u8; 32],
        pub_seed: [u8; 32],
        tree_height: u8,
    ) -> Result<()> {
        instructions::pq::init_pq_guard(ctx, merkle_root, pub_seed, tree_height)
    }

    pub fn init_pq_proof(
        ctx: &mut Context<InitPqProof>,
        action_hash: [u8; 32],
        leaf_index: u16,
    ) -> Result<()> {
        instructions::pq::init_pq_proof(ctx, action_hash, leaf_index)
    }

    pub fn append_pq_proof_chunk(
        ctx: &mut Context<AppendPqProofChunk>,
        offset: u16,
        chunk: Vec<u8>,
    ) -> Result<()> {
        instructions::pq::append_pq_proof_chunk(ctx, offset, chunk)
    }

    pub fn verify_pq_action(ctx: &mut Context<VerifyPqAction>) -> Result<()> {
        instructions::pq::verify_pq_action(ctx)
    }

    pub fn rotate_pq_root(
        ctx: &mut Context<RotatePqRoot>,
        new_merkle_root: [u8; 32],
        new_pub_seed: [u8; 32],
        new_tree_height: u8,
    ) -> Result<()> {
        instructions::pq::rotate_pq_root(ctx, new_merkle_root, new_pub_seed, new_tree_height)
    }
}
