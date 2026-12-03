use anchor_lang::{address, prelude::*};

use crate::{
    instruction,
    voucher_format::{encode_message, matches_proof, VOUCHER_LENGTH},
    Channel, MarketplaceError, ID,
};

const ED25519_PROGRAM: Address = address!("Ed25519SigVerify111111111111111111111111111");

pub fn voucher_message(
    chain_genesis: &[u8; 32],
    channel: &Address,
    channel_id: &[u8; 32],
    cumulative: u64,
) -> [u8; VOUCHER_LENGTH] {
    encode_message(
        chain_genesis,
        ID.as_array(),
        channel.as_array(),
        channel_id,
        cumulative,
    )
}

pub(crate) fn validate_voucher(
    instructions: &SysvarInstructions,
    chain_genesis: &[u8; 32],
    channel: &BorshAccount<Channel>,
    cumulative: u64,
) -> Result<()> {
    require!(
        chain_genesis != &[0u8; 32],
        MarketplaceError::InvalidVoucher
    );
    let current = instructions.get_instruction_relative(0)?;
    require_keys_eq!(
        *current.get_program_id(),
        ID,
        MarketplaceError::InvalidVoucher
    );
    require!(
        current
            .get_instruction_data()
            .starts_with(instruction::Settle::DISCRIMINATOR),
        MarketplaceError::InvalidVoucher
    );
    let proof = instructions.get_instruction_relative(-1)?;
    require_keys_eq!(
        *proof.get_program_id(),
        ED25519_PROGRAM,
        MarketplaceError::InvalidVoucher
    );
    let message = voucher_message(
        chain_genesis,
        channel.address(),
        &channel.channel_id,
        cumulative,
    );
    require!(
        matches_proof(
            proof.get_instruction_data(),
            channel.buyer.as_array(),
            &message
        ),
        MarketplaceError::InvalidVoucher
    );
    Ok(())
}
