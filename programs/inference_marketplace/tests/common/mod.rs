#![allow(dead_code)]
// The LiteSVM `TransactionResult` error is large. The helpers return it unchanged.
#![allow(clippy::result_large_err)]
use anchor_lang::{address, prelude::Address, AccountDeserialize, InstructionData};
use anchor_spl::token::spl_token as token;
use anchor_spl::token_interface::spl_token_2022;
use inference_marketplace::{
    instruction, voucher_message, AllowedMint, Config, GovernanceQueue, LabelDef, MarketplaceError,
    Provider, ProviderPayout, ProviderStats, ProviderTrust, ID,
};
use litesvm::{types::TransactionResult, LiteSVM};
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spl_associated_token_account_interface::{
    address::get_associated_token_address_with_program_id,
    instruction::create_associated_token_account_idempotent,
};

pub const TOKEN: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022: Address = address!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const SYSTEM: Address = address!("11111111111111111111111111111111");
pub const LOADER: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");
pub const INSTRUCTIONS: Address = address!("Sysvar1nstructions1111111111111111111111111");
pub const ED25519: Address = address!("Ed25519SigVerify111111111111111111111111111");
pub const PROXY_ID: Address = Address::new_from_array([77; 32]);

pub const VAULT_ADMIN: u8 = 1;
pub const VAULT_GUARDIAN: u8 = 2;
pub const VAULT_CURATOR: u8 = 3;
pub const VAULT_TREASURY: u8 = 4;
pub const VAULT_ALT_1: u8 = 5;
pub const VAULT_ALT_2: u8 = 6;

pub const DAY: i64 = 24 * 60 * 60;
pub const ADMIN_DELAY: i64 = 48 * 60 * 60;
pub const ADMIN_WINDOW: i64 = 7 * 24 * 60 * 60;
pub const TREASURY_DELAY: i64 = 24 * 60 * 60;

pub const MANIFEST: [u8; 32] = [42; 32];
pub const CHANNEL_ID: [u8; 32] = [17; 32];
pub const EVIDENCE: [u8; 32] = [5; 32];
pub const CHAIN_GENESIS: [u8; 32] = [0xce; 32];

/// Byte offsets inside a `ProviderStats` account, after the 8-byte discriminator.
pub const STATS_FEE_UNITS: usize = 8 + 32;
pub const STATS_FEE_BEARING_UNITS: usize = STATS_FEE_UNITS + 8;
pub const STATS_BAN_COUNT: usize = STATS_FEE_BEARING_UNITS + 8 + 8;

pub fn write(address: Address) -> AccountMeta {
    AccountMeta::new(address, false)
}

pub fn read(address: Address) -> AccountMeta {
    AccountMeta::new_readonly(address, false)
}

pub fn signer(address: Address, writable: bool) -> AccountMeta {
    if writable {
        AccountMeta::new(address, true)
    } else {
        AccountMeta::new_readonly(address, true)
    }
}

pub fn pda(seeds: &[&[u8]]) -> Address {
    Address::find_program_address(seeds, &ID).0
}

pub fn vault_pda(vault_id: u8) -> (Address, u8) {
    Address::find_program_address(&[b"vault", &[vault_id]], &PROXY_ID)
}

pub fn vault(vault_id: u8) -> Address {
    vault_pda(vault_id).0
}

pub fn stats_address(provider: &Address) -> Address {
    pda(&[b"stats", provider.as_ref()])
}

pub fn trust_address(provider: &Address) -> Address {
    pda(&[b"trust", provider.as_ref()])
}

pub fn fee_vault_address(mint: &Address) -> Address {
    pda(&[b"fees", mint.as_ref()])
}

pub fn allowed_mint_address(mint: &Address) -> Address {
    pda(&[b"mint", mint.as_ref()])
}

pub fn payout_address(provider: &Address) -> Address {
    pda(&[b"payout", provider.as_ref()])
}

pub fn label_address(name: &[u8; 16]) -> Address {
    pda(&[b"label", name])
}

pub fn provider_address(provider: &Address) -> Address {
    pda(&[b"provider", provider.as_ref()])
}

pub fn padded<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out[..text.len()].copy_from_slice(text);
    out
}

pub fn register_ix(provider: &Address) -> Instruction {
    ix(
        instruction::RegisterProvider {
            manifest_hash: MANIFEST,
        },
        vec![
            signer(*provider, true),
            write(provider_address(provider)),
            read(SYSTEM),
            write(stats_address(provider)),
        ],
    )
}

pub fn ix(args: impl InstructionData, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction {
        program_id: ID,
        accounts,
        data: args.data(),
    }
}

/// Wraps an `inference_marketplace` instruction in a CPI call from `PROXY_ID`,
/// signing with the off-curve vault PDA `vault_pda(vault_id)` via `invoke_signed`.
pub fn wrap_cpi(vault_id: u8, inner: Instruction) -> Instruction {
    let (vault_addr, bump) = vault_pda(vault_id);
    let signer_idx = inner
        .accounts
        .iter()
        .position(|m| m.pubkey == vault_addr && m.is_signer)
        .map(|i| i as u8)
        .unwrap_or(255);
    let mut accounts = Vec::with_capacity(1 + inner.accounts.len());
    accounts.push(read(inner.program_id));
    for meta in inner.accounts {
        if meta.pubkey == vault_addr && signer_idx != 255 {
            accounts.push(AccountMeta {
                pubkey: meta.pubkey,
                is_signer: false,
                is_writable: meta.is_writable,
            });
        } else {
            accounts.push(meta);
        }
    }
    let mut data = Vec::with_capacity(3 + inner.data.len());
    data.push(vault_id);
    data.push(bump);
    data.push(signer_idx);
    data.extend_from_slice(&inner.data);
    Instruction {
        program_id: PROXY_ID,
        accounts,
        data,
    }
}

/// Wraps an instruction via CPI with NO PDA signer (e.g., forwarding an EOA signer).
pub fn wrap_cpi_eoa(inner: Instruction) -> Instruction {
    let mut accounts = Vec::with_capacity(1 + inner.accounts.len());
    accounts.push(read(inner.program_id));
    accounts.extend(inner.accounts);
    let mut data = Vec::with_capacity(3 + inner.data.len());
    data.push(0);
    data.push(0);
    data.push(255);
    data.extend_from_slice(&inner.data);
    Instruction {
        program_id: PROXY_ID,
        accounts,
        data,
    }
}

pub fn send(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra: &[&Keypair],
    ixs: &[Instruction],
) -> TransactionResult {
    svm.expire_blockhash();
    let mut signers = vec![payer];
    signers.extend(extra);
    let message = Message::new_with_blockhash(ixs, Some(&payer.pubkey()), &svm.latest_blockhash());
    let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(message), &signers).unwrap();
    svm.send_transaction(tx)
}

pub fn create_token_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: Address,
    owner: Address,
) -> Address {
    create_token_account_with_program(svm, payer, mint, owner, TOKEN)
}

pub fn create_token_account_with_program(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: Address,
    owner: Address,
    token_program: Address,
) -> Address {
    let create =
        create_associated_token_account_idempotent(&payer.pubkey(), &owner, &mint, &token_program);
    send(svm, payer, &[], &[create]).unwrap();
    get_associated_token_address_with_program_id(&owner, &mint, &token_program)
}

pub fn mint_tokens_with_program(
    svm: &mut LiteSVM,
    authority: &Keypair,
    mint: Address,
    dest: Address,
    amount: u64,
    token_program: Address,
) {
    let ix = spl_token_2022::instruction::mint_to(
        &token_program,
        &mint,
        &dest,
        &authority.pubkey(),
        &[],
        amount,
    )
    .unwrap();
    send(svm, authority, &[], &[ix]).unwrap();
}

pub fn proof_for_genesis(
    buyer: &Keypair,
    chain_genesis: &[u8; 32],
    channel: Address,
    cumulative: u64,
) -> Instruction {
    let message = voucher_message(chain_genesis, &channel, &CHANNEL_ID, cumulative);
    let signature = buyer.sign_message(&message);
    let mut data = vec![
        1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 156, 0, 255, 255,
    ];
    data.extend_from_slice(buyer.pubkey().as_ref());
    data.extend_from_slice(signature.as_ref());
    data.extend_from_slice(&message);
    Instruction {
        program_id: ED25519,
        accounts: vec![],
        data,
    }
}

pub fn proof(buyer: &Keypair, channel: Address, cumulative: u64) -> Instruction {
    proof_for_genesis(buyer, &CHAIN_GENESIS, channel, cumulative)
}

pub struct Market {
    pub svm: LiteSVM,
    /// Dedicated deployer / executor keypair (upgrade authority at init; pays tx fees & rent).
    pub deployer: Keypair,
    /// Off-curve multisig vault PDAs (0 lamports; sign only via CPI from `PROXY_ID`).
    pub admin_vault: Address,
    pub guardian_vault: Address,
    pub curator_vault: Address,
    pub treasury_vault: Address,
    pub alt_vault: Address,
    pub alt_vault_2: Address,
    /// Operational / user keypairs.
    pub verifier: Keypair,
    pub buyer: Keypair,
    pub provider: Keypair,
    pub stranger: Keypair,
    /// Treasury EOA keypair kept for testing closed/reassigned ATA failure resilience.
    pub treasury_eoa: Keypair,
    pub mint: Address,
    pub buyer_tokens: Address,
    pub provider_tokens: Address,
    pub treasury_tokens: Address,
    pub fee_vault: Address,
    pub config: Address,
    pub governance: Address,
    pub chain_genesis: [u8; 32],
    pub provider_record: Address,
    pub provider_stats: Address,
}

#[derive(Clone, Copy)]
pub enum Role {
    Admin,
    Guardian,
    Curator,
    AltVault,
    AltVault2,
    Verifier,
    Provider,
    Buyer,
    Stranger,
}

impl Market {
    pub fn new() -> Self {
        Self::with_fee(250)
    }

    pub fn with_fee(fee_bps: u16) -> Self {
        Self::with_fee_and_genesis(fee_bps, CHAIN_GENESIS)
    }

    pub fn with_fee_and_genesis(fee_bps: u16, chain_genesis: [u8; 32]) -> Self {
        let artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/deploy/inference_marketplace.so");
        Self::with_keys_and_genesis(fee_bps, artifact, 0, chain_genesis)
    }

    pub fn with_program(fee_bps: u16, artifact: impl AsRef<std::path::Path>) -> Self {
        Self::with_keys(fee_bps, artifact, 0)
    }

    /// Fixed keys per `seed`, so a compute-unit figure is repeatable: the cost of a PDA
    /// derivation depends on the key it is derived from.
    pub fn with_keys(fee_bps: u16, artifact: impl AsRef<std::path::Path>, seed: u8) -> Self {
        Self::with_keys_and_genesis(fee_bps, artifact, seed, CHAIN_GENESIS)
    }

    pub fn with_keys_and_genesis(
        fee_bps: u16,
        artifact: impl AsRef<std::path::Path>,
        seed: u8,
        chain_genesis: [u8; 32],
    ) -> Self {
        let key = |n: u8| Keypair::new_from_array([seed.wrapping_mul(31).wrapping_add(n); 32]);
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(ID, artifact)
            .expect("build the SBF program with Anchor first");
        let proxy_artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/deploy/test_multisig_proxy.so");
        svm.add_program_from_file(PROXY_ID, proxy_artifact)
            .expect("build test_multisig_proxy.so first");

        let deployer = key(1);
        let verifier = key(3);
        let buyer = key(4);
        let provider = key(5);
        let stranger = key(7);
        let treasury_eoa = key(8);
        for key in [&deployer, &verifier, &buyer, &provider, &stranger] {
            svm.airdrop(&key.pubkey(), 2_000_000_000).unwrap();
        }
        svm.set_sysvar(&Clock {
            unix_timestamp: 100,
            ..Clock::default()
        });

        let admin_vault = vault(VAULT_ADMIN);
        let guardian_vault = vault(VAULT_GUARDIAN);
        let curator_vault = vault(VAULT_CURATOR);
        let treasury_vault = vault(VAULT_TREASURY);
        let alt_vault = vault(VAULT_ALT_1);
        let alt_vault_2 = vault(VAULT_ALT_2);

        let mint_key = key(9);
        let mint = mint_key.pubkey();
        let mint_space = token::state::Mint::LEN;
        let create = solana_system_interface::instruction::create_account(
            &deployer.pubkey(),
            &mint,
            svm.minimum_balance_for_rent_exemption(mint_space),
            mint_space as u64,
            &TOKEN,
        );
        let init = token::instruction::initialize_mint2(&TOKEN, &mint, &deployer.pubkey(), None, 6)
            .unwrap();
        send(&mut svm, &deployer, &[&mint_key], &[create, init]).unwrap();
        let buyer_tokens = create_token_account(&mut svm, &deployer, mint, buyer.pubkey());
        let provider_tokens = create_token_account(&mut svm, &deployer, mint, provider.pubkey());
        let treasury_tokens = create_token_account(&mut svm, &deployer, mint, treasury_vault);
        let fee_vault = fee_vault_address(&mint);
        let mint_to = token::instruction::mint_to(
            &TOKEN,
            &mint,
            &buyer_tokens,
            &deployer.pubkey(),
            &[],
            10_000,
        )
        .unwrap();
        send(&mut svm, &deployer, &[], &[mint_to]).unwrap();

        let config = pda(&[b"config"]);
        let governance = pda(&[b"governance"]);
        let data_address = Address::find_program_address(&[ID.as_ref()], &LOADER).0;
        let mut program_data = svm.get_account(&data_address).unwrap();
        // LiteSVM program fixtures are immutable by default. Set the canonical
        // ProgramData authority to exercise initialization with a local deployer.
        program_data.data[12] = 1;
        program_data.data[13..45].copy_from_slice(deployer.pubkey().as_ref());
        svm.set_account(data_address, program_data).unwrap();
        let init_for = |authority: &Keypair, admin_addr: Address, guardian_addr: Address| {
            ix(
                instruction::Initialize {
                    admin: admin_addr,
                    treasury: treasury_vault,
                    guardian: guardian_addr,
                    verifier: verifier.pubkey(),
                    fee_bps,
                    chain_genesis,
                },
                vec![
                    write(config),
                    write(governance),
                    signer(authority.pubkey(), true),
                    read(data_address),
                    read(mint),
                    write(fee_vault),
                    read(TOKEN),
                    read(SYSTEM),
                ],
            )
        };
        // Non-upgrade-authority fails.
        send(
            &mut svm,
            &buyer,
            &[],
            &[init_for(&buyer, admin_vault, guardian_vault)],
        )
        .unwrap_err();
        // On-curve EOA admin or guardian is rejected (MultisigRequired).
        send(
            &mut svm,
            &deployer,
            &[],
            &[init_for(&deployer, deployer.pubkey(), guardian_vault)],
        )
        .unwrap_err();
        send(
            &mut svm,
            &deployer,
            &[],
            &[init_for(&deployer, admin_vault, stranger.pubkey())],
        )
        .unwrap_err();
        // Valid off-curve admin and guardian succeed.
        send(
            &mut svm,
            &deployer,
            &[],
            &[init_for(&deployer, admin_vault, guardian_vault)],
        )
        .unwrap();

        let provider_record = pda(&[b"provider", provider.pubkey().as_ref()]);
        let provider_stats = pda(&[b"stats", provider.pubkey().as_ref()]);
        let register = register_ix(&provider.pubkey());
        send(&mut svm, &provider, &[], &[register]).unwrap();

        Self {
            svm,
            deployer,
            admin_vault,
            guardian_vault,
            curator_vault,
            treasury_vault,
            alt_vault,
            alt_vault_2,
            verifier,
            buyer,
            provider,
            stranger,
            treasury_eoa,
            mint,
            buyer_tokens,
            provider_tokens,
            treasury_tokens,
            fee_vault,
            config,
            governance,
            chain_genesis,
            provider_record,
            provider_stats,
        }
    }

    pub fn attest(&mut self, expires_at: i64) {
        let attest = ix(
            instruction::AttestProvider {
                manifest_hash: MANIFEST,
                evidence_hash: [91; 32],
                expires_at,
            },
            vec![
                read(self.config),
                signer(self.verifier.pubkey(), false),
                write(self.provider_record),
            ],
        );
        send(&mut self.svm, &self.verifier, &[], &[attest]).unwrap();
    }

    pub fn channel(&self, sequence: u64) -> Address {
        pda(&[
            b"channel",
            self.buyer.pubkey().as_ref(),
            &sequence.to_le_bytes(),
        ])
    }

    pub fn vault(&self, sequence: u64) -> Address {
        pda(&[b"vault", self.channel(sequence).as_ref()])
    }

    pub fn open(&mut self, sequence: u64, expires_at: i64, max_fee_bps: u16) -> TransactionResult {
        self.open_with_deposit(sequence, 1_000, expires_at, max_fee_bps)
    }

    pub fn open_with_deposit(
        &mut self,
        sequence: u64,
        deposit: u64,
        expires_at: i64,
        max_fee_bps: u16,
    ) -> TransactionResult {
        let open = self.open_ix_with_deposit(sequence, deposit, expires_at, max_fee_bps);
        send(&mut self.svm, &self.buyer, &[], &[open])
    }

    pub fn open_ix(&self, sequence: u64, expires_at: i64, max_fee_bps: u16) -> Instruction {
        self.open_ix_with_deposit(sequence, 1_000, expires_at, max_fee_bps)
    }

    pub fn open_ix_with_deposit(
        &self,
        sequence: u64,
        deposit: u64,
        expires_at: i64,
        max_fee_bps: u16,
    ) -> Instruction {
        let channel = self.channel(sequence);
        let vault = self.vault(sequence);
        let buyer_sequence = pda(&[b"buyer", self.buyer.pubkey().as_ref()]);
        ix(
            instruction::OpenChannel {
                sequence,
                channel_id: CHANNEL_ID,
                deposit,
                expires_at,
                max_fee_bps,
                expected_manifest_hash: MANIFEST,
            },
            vec![
                write(self.config),
                signer(self.buyer.pubkey(), true),
                write(buyer_sequence),
                read(self.provider_record),
                write(channel),
                read(self.mint),
                write(self.buyer_tokens),
                write(vault),
                read(TOKEN),
                read(SYSTEM),
                read(allowed_mint_address(&self.mint)),
            ],
        )
    }

    pub fn settle_ix(&self, sequence: u64, cumulative: u64) -> Instruction {
        ix(
            instruction::Settle { cumulative },
            vec![
                write(self.channel(sequence)),
                read(self.mint),
                write(self.vault(sequence)),
                write(self.provider_tokens),
                write(self.fee_vault),
                read(INSTRUCTIONS),
                read(TOKEN),
                write(self.provider_stats),
                read(self.governance),
                read(payout_address(&self.provider.pubkey())),
            ],
        )
    }

    pub fn settle(&mut self, sequence: u64, cumulative: u64) -> TransactionResult {
        self.settle_as(Role::Provider, sequence, cumulative)
    }

    pub fn settle_as(&mut self, role: Role, sequence: u64, cumulative: u64) -> TransactionResult {
        let proof = proof_for_genesis(
            &self.buyer,
            &self.chain_genesis,
            self.channel(sequence),
            cumulative,
        );
        let settle = self.settle_ix(sequence, cumulative);
        self.send_as(role, &[proof, settle])
    }

    pub fn reclaim(&mut self, sequence: u64) -> TransactionResult {
        let reclaim = ix(
            instruction::Reclaim {},
            vec![
                write(self.channel(sequence)),
                read(self.mint),
                write(self.vault(sequence)),
                write(self.buyer.pubkey()),
                write(self.buyer_tokens),
                read(TOKEN),
            ],
        );
        send(&mut self.svm, &self.deployer, &[], &[reclaim])
    }

    pub fn balance(&self, account: Address) -> u64 {
        let data = self.svm.get_account(&account).expect("token account").data;
        u64::from_le_bytes(data[64..72].try_into().unwrap())
    }

    pub fn allowed_mint_state(&self, mint: &Address) -> Option<AllowedMint> {
        let data = self.data(&allowed_mint_address(mint))?;
        Some(AllowedMint::try_deserialize(&mut data.as_slice()).unwrap())
    }

    pub fn payout_state(&self, provider: &Address) -> Option<ProviderPayout> {
        let data = self.data(&payout_address(provider))?;
        Some(ProviderPayout::try_deserialize(&mut data.as_slice()).unwrap())
    }

    pub fn clock(&mut self, now: i64) {
        self.svm.set_sysvar(&Clock {
            unix_timestamp: now,
            ..Clock::default()
        });
    }

    pub fn key(&self, role: Role) -> Address {
        match role {
            Role::Admin => self.admin_vault,
            Role::Guardian => self.guardian_vault,
            Role::Curator => self.curator_vault,
            Role::AltVault => self.alt_vault,
            Role::AltVault2 => self.alt_vault_2,
            Role::Verifier => self.verifier.pubkey(),
            Role::Provider => self.provider.pubkey(),
            Role::Buyer => self.buyer.pubkey(),
            Role::Stranger => self.stranger.pubkey(),
        }
    }

    pub fn vault_id(role: Role) -> Option<u8> {
        match role {
            Role::Admin => Some(VAULT_ADMIN),
            Role::Guardian => Some(VAULT_GUARDIAN),
            Role::Curator => Some(VAULT_CURATOR),
            Role::AltVault => Some(VAULT_ALT_1),
            Role::AltVault2 => Some(VAULT_ALT_2),
            _ => None,
        }
    }

    pub fn payer_for(&self, role: Role) -> Address {
        match role {
            Role::Admin | Role::Guardian | Role::Curator | Role::AltVault | Role::AltVault2 => {
                self.deployer.pubkey()
            }
            Role::Verifier => self.verifier.pubkey(),
            Role::Provider => self.provider.pubkey(),
            Role::Buyer => self.buyer.pubkey(),
            Role::Stranger => self.stranger.pubkey(),
        }
    }

    /// Sends instructions directly as `role` (for EOA roles) or via CPI through `PROXY_ID`
    /// with `deployer` paying fees/rent (for off-curve vault roles).
    pub fn send_as(&mut self, role: Role, ixs: &[Instruction]) -> TransactionResult {
        if let Some(vid) = Self::vault_id(role) {
            let wrapped: Vec<Instruction> = ixs.iter().cloned().map(|i| wrap_cpi(vid, i)).collect();
            return send(&mut self.svm, &self.deployer, &[], &wrapped);
        }
        let payer = match role {
            Role::Verifier => &self.verifier,
            Role::Provider => &self.provider,
            Role::Buyer => &self.buyer,
            Role::Stranger => &self.stranger,
            _ => unreachable!(),
        };
        send(&mut self.svm, payer, &[], ixs)
    }

    /// Sends instructions via CPI for ANY role (using `wrap_cpi_eoa` for EOA roles),
    /// to test authorization checks past the CPI-only gate.
    pub fn send_cpi_as(&mut self, role: Role, ixs: &[Instruction]) -> TransactionResult {
        if let Some(vid) = Self::vault_id(role) {
            let wrapped: Vec<Instruction> = ixs.iter().cloned().map(|i| wrap_cpi(vid, i)).collect();
            return send(&mut self.svm, &self.deployer, &[], &wrapped);
        }
        let wrapped: Vec<Instruction> = ixs.iter().cloned().map(wrap_cpi_eoa).collect();
        let payer = match role {
            Role::Verifier => &self.verifier,
            Role::Provider => &self.provider,
            Role::Buyer => &self.buyer,
            Role::Stranger => &self.stranger,
            _ => unreachable!(),
        };
        send(&mut self.svm, payer, &[], &wrapped)
    }

    pub fn set_paused_ix(&self, authority: Address, paused: bool) -> Instruction {
        ix(
            instruction::SetPaused { paused },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn set_fee_ix(&self, authority: Address, fee_bps: u16) -> Instruction {
        ix(
            instruction::SetFee { fee_bps },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn set_verifier_ix(&self, authority: Address, verifier: Address) -> Instruction {
        ix(
            instruction::SetVerifier { verifier },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn set_curator_ix(
        &self,
        authority: Address,
        curator: Address,
        void_grants: bool,
    ) -> Instruction {
        ix(
            instruction::SetCurator {
                curator,
                void_grants,
            },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn set_guardian_ix(&self, authority: Address, guardian: Address) -> Instruction {
        ix(
            instruction::SetGuardian { guardian },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn propose_treasury_ix(&self, authority: Address, treasury: Address) -> Instruction {
        ix(
            instruction::ProposeTreasury { treasury },
            vec![
                write(self.config),
                write(self.governance),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn apply_treasury_ix(&self, authority: Address) -> Instruction {
        ix(
            instruction::ApplyTreasury {},
            vec![
                write(self.config),
                write(self.governance),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn propose_admin_ix(&self, authority: Address, admin: Address) -> Instruction {
        ix(
            instruction::ProposeAdmin { admin },
            vec![
                write(self.config),
                write(self.governance),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn accept_admin_ix(&self, authority: Address) -> Instruction {
        ix(
            instruction::AcceptAdmin {},
            vec![
                write(self.config),
                write(self.governance),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn set_circuit_breaker_ix(
        &self,
        authority: Address,
        max_channel_deposit: u64,
        window_inflow_cap: u64,
        window_duration_secs: i64,
    ) -> Instruction {
        ix(
            instruction::SetCircuitBreaker {
                max_channel_deposit,
                window_inflow_cap,
                window_duration_secs,
            },
            vec![
                write(self.config),
                signer(authority, false),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn withdraw_fees_ix(&self, treasury_tokens: Address) -> Instruction {
        ix(
            instruction::WithdrawFees {},
            vec![
                read(self.config),
                read(self.mint),
                write(self.fee_vault),
                write(treasury_tokens),
                read(TOKEN),
            ],
        )
    }

    pub fn define_label_ix(
        &self,
        admin: Address,
        payer: Address,
        name: [u8; 16],
        meaning: [u8; 64],
    ) -> Instruction {
        ix(
            instruction::DefineLabel { name, meaning },
            vec![
                write(self.config),
                signer(admin, false),
                signer(payer, true),
                write(label_address(&name)),
                read(INSTRUCTIONS),
                read(SYSTEM),
            ],
        )
    }

    pub fn set_label_ix(
        &self,
        curator: Address,
        payer: Address,
        provider: Address,
        label: u8,
        expires_at: i64,
        evidence_hash: [u8; 32],
    ) -> Instruction {
        ix(
            instruction::SetLabel {
                label,
                expires_at,
                evidence_hash,
            },
            vec![
                read(self.config),
                signer(curator, false),
                signer(payer, true),
                read(provider_address(&provider)),
                write(trust_address(&provider)),
                read(INSTRUCTIONS),
                read(SYSTEM),
            ],
        )
    }

    pub fn clear_label_ix(&self, curator: Address, provider: Address, label: u8) -> Instruction {
        ix(
            instruction::ClearLabel { label },
            vec![
                read(self.config),
                signer(curator, false),
                write(trust_address(&provider)),
                read(INSTRUCTIONS),
            ],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_info_ix(
        &self,
        curator: Address,
        payer: Address,
        provider: Address,
        operator: &[u8],
        jurisdiction: [u8; 2],
        website: &[u8],
        note: &[u8],
    ) -> Instruction {
        ix(
            instruction::SetProviderInfo {
                operator: padded(operator),
                jurisdiction,
                website: padded(website),
                note: padded(note),
            },
            vec![
                read(self.config),
                signer(curator, false),
                signer(payer, true),
                read(provider_address(&provider)),
                write(trust_address(&provider)),
                read(INSTRUCTIONS),
                read(SYSTEM),
            ],
        )
    }

    pub fn require_label_ix(&self, provider: Address, label: u8) -> Instruction {
        ix(
            instruction::RequireLabel { label },
            vec![
                read(self.config),
                read(provider_address(&provider)),
                read(trust_address(&provider)),
            ],
        )
    }

    pub fn ban_ix(&self, authority: Address, provider: Address, banned: bool) -> Instruction {
        ix(
            instruction::SetProviderBanned { banned },
            vec![
                read(self.config),
                signer(authority, false),
                write(provider_address(&provider)),
                write(stats_address(&provider)),
                read(INSTRUCTIONS),
            ],
        )
    }

    pub fn appoint_curator(&mut self) {
        let appoint = self.set_curator_ix(self.admin_vault, self.curator_vault, false);
        self.send_as(Role::Admin, &[appoint]).unwrap();
    }

    pub fn define(&mut self, name: &str) {
        let define = self.define_label_ix(
            self.admin_vault,
            self.deployer.pubkey(),
            padded(name.as_bytes()),
            padded(format!("{name} meaning").as_bytes()),
        );
        self.send_as(Role::Admin, &[define]).unwrap();
    }

    pub fn grant(&mut self, label: u8, expires_at: i64) -> TransactionResult {
        let grant = self.set_label_ix(
            self.curator_vault,
            self.deployer.pubkey(),
            self.provider.pubkey(),
            label,
            expires_at,
            EVIDENCE,
        );
        self.send_as(Role::Curator, &[grant])
    }

    pub fn ban(&mut self, role: Role, banned: bool) -> TransactionResult {
        let ban = self.ban_ix(self.key(role), self.provider.pubkey(), banned);
        self.send_cpi_as(role, &[ban])
    }

    /// A second registered provider with its own funded wallet.
    pub fn register_other(&mut self) -> Keypair {
        let other = Keypair::new();
        self.svm.airdrop(&other.pubkey(), 2_000_000_000).unwrap();
        let register = register_ix(&other.pubkey());
        send(&mut self.svm, &other, &[], &[register]).unwrap();
        other
    }

    pub fn data(&self, address: &Address) -> Option<Vec<u8>> {
        self.svm.get_account(address).map(|account| account.data)
    }

    pub fn config_state(&self) -> Config {
        Config::try_deserialize(&mut self.data(&self.config).unwrap().as_slice()).unwrap()
    }

    pub fn governance_state(&self) -> GovernanceQueue {
        GovernanceQueue::try_deserialize(&mut self.data(&self.governance).unwrap().as_slice())
            .unwrap()
    }

    pub fn record_of(&self, provider: &Address) -> Provider {
        let data = self
            .data(&provider_address(provider))
            .expect("provider record");
        Provider::try_deserialize(&mut data.as_slice()).unwrap()
    }

    pub fn stats_of(&self, provider: &Address) -> ProviderStats {
        let data = self.data(&stats_address(provider)).expect("stats account");
        ProviderStats::try_deserialize(&mut data.as_slice()).unwrap()
    }

    pub fn trust_of(&self, provider: &Address) -> Option<ProviderTrust> {
        let data = self.data(&trust_address(provider))?;
        Some(ProviderTrust::try_deserialize(&mut data.as_slice()).unwrap())
    }

    pub fn label_def(&self, name: &[u8; 16]) -> Option<LabelDef> {
        let data = self.data(&label_address(name))?;
        Some(LabelDef::try_deserialize(&mut data.as_slice()).unwrap())
    }

    /// Overwrite bytes of a program-owned account, to reach states no transaction can.
    pub fn poke(&mut self, address: Address, offset: usize, bytes: &[u8]) {
        let mut account = self.svm.get_account(&address).unwrap();
        account.data[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.svm.set_account(address, account).unwrap();
    }
}

/// Asserts the transaction failed with this program error in instruction `index`.
pub fn fails_with(result: TransactionResult, index: u8, error: MarketplaceError) {
    let failure = result.expect_err("the transaction must fail");
    assert_eq!(
        format!("{:?}", failure.err),
        format!("InstructionError({index}, Custom({}))", error as u32 + 6000),
        "{:?}",
        failure.meta.logs
    );
}

/// Asserts the transaction failed and returns the debug text of its error.
pub fn fails(result: TransactionResult) -> String {
    format!("{:?}", result.expect_err("the transaction must fail").err)
}
