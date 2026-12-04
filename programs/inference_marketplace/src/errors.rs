use anchor_lang::prelude::*;

#[error_code]
pub enum MarketplaceError {
    #[msg("Signer is not authorized for this operation")]
    Unauthorized,
    #[msg("Invalid input or counter overflow")]
    InvalidValue,
    #[msg("Protocol fee exceeds 1,000 basis points")]
    InvalidFee,
    #[msg("Deadline is outside the allowed window")]
    InvalidDeadline,
    #[msg("Opening payment channels is paused")]
    Paused,
    #[msg("Provider is banned")]
    ProviderBanned,
    #[msg("Provider requires a current attestation from the active verifier")]
    AttestationRequired,
    #[msg("Attestation does not match the registered provider manifest")]
    WrongManifest,
    #[msg("Channel sequence does not match the buyer's next sequence")]
    WrongSequence,
    #[msg("Channel settlement deadline has passed")]
    ChannelExpired,
    #[msg("Channel still has time and funds available for settlement")]
    ChannelStillOpen,
    #[msg("Cumulative payment must increase and remain within the deposit")]
    InvalidCumulative,
    #[msg("Previous instruction must verify the buyer's exact Ed25519 voucher")]
    InvalidVoucher,
    #[msg(
        "Expected a USD-denominated SPL or Token-2022 mint with six decimals and safe extensions"
    )]
    InvalidMint,
    #[msg("Current protocol fee exceeds the buyer's limit")]
    FeeAboveLimit,
    #[msg("Expected the wallet's canonical associated token account")]
    InvalidTokenAccount,
    #[msg("Text is not printable ASCII in the required form")]
    InvalidText,
    #[msg("The label vocabulary is full")]
    VocabularyFull,
    #[msg("Label is not defined in the vocabulary")]
    UnknownLabel,
    #[msg("Provider already holds the maximum number of labels")]
    LabelSlotsFull,
    #[msg("Provider does not hold this label")]
    LabelNotGranted,
    #[msg("Provider does not hold a current grant of the required label")]
    LabelRequired,
    #[msg("Privileged instruction must be invoked via CPI from a multisig or governance program")]
    CpiRequired,
    #[msg("Governance role must be an off-curve PDA (multisig vault)")]
    MultisigRequired,
    #[msg("Scheduled governance action has not reached its activation time")]
    TimelockActive,
    #[msg("Pending governance proposal has expired")]
    ProposalExpired,
    #[msg("No pending governance proposal exists")]
    NoPendingProposal,
    #[msg("Channel deposit exceeds the active circuit-breaker limit")]
    CircuitBreakerTripped,
    #[msg("Post-quantum governance guard requires a verified WOTS+/XMSS approval for this action")]
    PqApprovalRequired,
    #[msg("Post-quantum WOTS+/XMSS signature or Merkle proof is invalid")]
    InvalidPqProof,
    #[msg("Post-quantum one-time WOTS+ leaf index has already been spent")]
    PqLeafAlreadyUsed,
    #[msg("Post-quantum proof buffer is incomplete or invalid")]
    PqProofIncomplete,
    #[msg("USD mint is not registered or is disabled for new deposits")]
    MintDisabled,
}
