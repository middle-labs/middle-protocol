//! Minimal test-only CPI proxy simulating an on-chain multisig vault (e.g., Squads v4)
//! for LiteSVM integration tests. Never deployed to devnet or mainnet.

use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    entrypoint,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

const MAX_INNER_ACCOUNTS: usize = 16;

entrypoint!(process_instruction);

/// Wire format:
/// - `data[0]`: vault seed byte (`[b"vault", &[vault_id], &[bump]]`)
/// - `data[1]`: canonical PDA bump
/// - `data[2]`: index within `accounts[1..]` to mark as PDA signer (`255` = no PDA signer)
/// - `data[3..]`: inner instruction data passed to `accounts[0]`
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.len() < 3 || accounts.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let vault_id = [instruction_data[0]];
    let bump = [instruction_data[1]];
    let signer_idx = usize::from(instruction_data[2]);
    let inner_data = &instruction_data[3..];

    let target_program = accounts[0].address();
    let inner_accounts = &accounts[1..];
    if inner_accounts.len() > MAX_INNER_ACCOUNTS {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut metas = Vec::with_capacity(inner_accounts.len());
    let mut views: Vec<&AccountView> = Vec::with_capacity(inner_accounts.len());
    for (idx, account) in inner_accounts.iter().enumerate() {
        let is_signer = account.is_signer() || (signer_idx != 255 && idx == signer_idx);
        metas.push(InstructionAccount::new(
            account.address(),
            account.is_writable(),
            is_signer,
        ));
        views.push(account);
    }

    let ix = InstructionView {
        program_id: target_program,
        accounts: &metas,
        data: inner_data,
    };
    if signer_idx == 255 {
        invoke_signed_with_bounds::<MAX_INNER_ACCOUNTS, _>(&ix, &views, &[])
    } else {
        let seeds = [
            Seed::from(b"vault".as_slice()),
            Seed::from(vault_id.as_slice()),
            Seed::from(bump.as_slice()),
        ];
        let signers = [Signer::from(&seeds)];
        invoke_signed_with_bounds::<MAX_INNER_ACCOUNTS, _>(&ix, &views, &signers)
    }
}
