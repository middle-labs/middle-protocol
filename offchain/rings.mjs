import { createHash } from 'node:crypto';
import {
  LocalKeys,
  LocalShieldedKeys,
  NullifierKey,
  SHIELDED_POOL_PROGRAM_ID,
  SOL_MINT,
  SPL_TOKEN_PROGRAM_ID,
  ShieldedAddress,
  ViewingKey,
  Wallet,
  buildDepositTransaction,
  buildMultiTransferTransaction,
  buildRegistrationTransaction,
  buildTransferTransaction,
  buildWithdrawalTransaction,
  createSprClient,
  getPrivateTokenBalances,
  getPrivateTransactions,
  initializePoseidon,
  syncWallet,
} from '@heliuslabs/spr';
import { getAssociatedTokenAddress, getSplAssetRegistryAddress } from '@heliuslabs/spr/addresses';
import { SignedTeePolicy } from '@heliuslabs/spr/client';
import { decodeSplAssetRegistry } from '@heliuslabs/spr/interface';
import { compileUnsignedTransaction } from '@heliuslabs/spr/internal';
import { approveIntent } from '@heliuslabs/spr/transaction';
import {
  AccountRole,
  address,
  appendTransactionMessageInstructions,
  assertIsTransactionWithinSizeLimit,
  assertIsTransactionWithBlockhashLifetime,
  compileTransaction,
  decompileTransactionMessage,
  getCompiledTransactionMessageDecoder,
} from '@solana/kit';
import { DEVNET_USDC, MAINNET_USDC, SYSTEM } from './marketplace.mjs';

export const RINGS_USDC = Object.freeze({
  devnet: address(DEVNET_USDC),
  mainnet: address(MAINNET_USDC),
});

export const ED25519_PROGRAM = address('Ed25519SigVerify111111111111111111111111111');
export const ASSOCIATED_TOKEN_PROGRAM = address('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
export const DEFAULT_EPHEMERAL_GAS_LAMPORTS = 10_000_000n; // 0.01 SOL for channel/ATA rent + tx fees
export const MAX_MULTI_TRANSFER_RECIPIENTS = 15;
export const COMPOUND_COMPUTE_UNIT_LIMIT = 1_000_000;

const FEE_DENOMINATOR = 10_000n;
const OPEN_CHANNEL = createHash('sha256').update('global:open_channel').digest().subarray(0, 8);
const REQUIRE_LABEL = createHash('sha256').update('global:require_label').digest().subarray(0, 8);
const SETTLE_CHANNEL = createHash('sha256').update('global:settle').digest().subarray(0, 8);
const RECLAIM_CHANNEL = createHash('sha256').update('global:reclaim').digest().subarray(0, 8);
const WITHDRAW_FEES = createHash('sha256').update('global:withdraw_fees').digest().subarray(0, 8);

const SHIELDED_ADDRESS_HEX_LEN = 198; // 99 bytes (ShieldedAddress.toBytes() wire format)

export function settlementNetProviderAmount(settled, cumulative, feeBps) {
  if (typeof settled !== 'bigint' || typeof cumulative !== 'bigint' || cumulative <= settled) {
    throw new Error('Cumulative amount must exceed settled amount');
  }
  const bps = BigInt(feeBps);
  if (bps < 0n || bps > FEE_DENOMINATOR) {
    throw new Error('Invalid fee basis points');
  }
  const delta = cumulative - settled;
  const cumulativeFee = (amount) => (amount * bps) / FEE_DENOMINATOR;
  const fee = cumulativeFee(cumulative) - cumulativeFee(settled);
  return { delta, fee, provider: delta - fee };
}

/**
 * Parses either a `ShieldedAddress` instance, a hex-encoded `ShieldedAddress`
 * (198 hex chars), or a standard Solana base58 address (resolved via the Helius
 * UserRegistry when passed to deposit/transfer builders).
 */
export function parseShieldedRecipient(raw) {
  if (raw instanceof ShieldedAddress) return raw;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`Expected a shielded address (${SHIELDED_ADDRESS_HEX_LEN} hex chars) or Solana address`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === SHIELDED_ADDRESS_HEX_LEN && /^[0-9a-fA-F]+$/.test(trimmed)) {
    return ShieldedAddress.fromBytes(Uint8Array.from(Buffer.from(trimmed, 'hex')));
  }
  return address(trimmed);
}

export async function connectRings({ apiKey, network = 'devnet' }) {
  if (!Object.hasOwn(RINGS_USDC, network) || typeof apiKey !== 'string' || !apiKey.trim()) {
    throw new Error('Rings requires a Helius API key and devnet or mainnet');
  }
  const solanaRpcUrl = new URL(`https://${network}.helius-rpc.com/`);
  solanaRpcUrl.searchParams.set('api-key', apiKey.trim());
  const client = await createSprClient({
    solanaRpcUrl,
    commitment: 'finalized',
    proofDataSource: 'prover',
    proverTee: SignedTeePolicy.forNetwork(network),
    // Includes a Rings withdrawal/deposit, optional ATA creation, and an Anchor marketplace instruction.
    computeUnitLimit: COMPOUND_COMPUTE_UNIT_LIMIT,
  });
  return Object.freeze({ client, mint: RINGS_USDC[network], network });
}

export async function prepareRingsRegistration({ rings, walletKeypair }) {
  const identity = walletKeypair.shieldedAddress();
  return buildRegistrationTransaction({
    client: rings.client,
    owner: identity.solanaAddress(),
    address: identity,
  });
}

/**
 * Withdraws native SOL from a shielded Ring balance to an ephemeral channel keypair.
 *
 * Security / privacy requirement: `feePayer` MUST be an independent sponsor/relayer distinct
 * from the shielded owner (`walletKeypair.shieldedAddress().solanaAddress()`). That causes
 * `walletKeypair` to authorize inside the ZK proof (`owner: walletKeypair`) so the main wallet
 * never appears on-chain as signer or fee payer of the ephemeral funding transaction.
 */
export async function prepareRingsGasWithdrawal({
  rings,
  walletKeypair,
  recipient,
  lamports = DEFAULT_EPHEMERAL_GAS_LAMPORTS,
  feePayer,
}) {
  checkAmount(lamports);
  const recipientAddress = address(recipient);
  const identity = walletKeypair.shieldedAddress();
  const ownerSolana = identity.solanaAddress();
  if (!feePayer) {
    throw new Error('Ephemeral gas withdrawal requires a separate --gas-fee-payer relayer so the main wallet never appears on-chain');
  }
  const effectiveFeePayer = address(feePayer);
  if (effectiveFeePayer === ownerSolana) {
    throw new Error('Gas withdrawal feePayer must differ from the main Rings wallet to prevent on-chain linking');
  }

  const { client } = rings;
  const wallet = new Wallet({ identity });
  const keys = LocalKeys.fromKeypair(walletKeypair, client.proofService);
  try {
    await syncWallet({ client, wallet, keys });

    return await buildWithdrawalTransaction({
      client,
      wallet,
      keys,
      feePayer: effectiveFeePayer,
      owner: walletKeypair,
      recipient: recipientAddress,
      asset: SOL_MINT,
      amount: lamports,
      async approve({ intent }) {
        if (intent.kind !== 'withdrawal' || intent.asset !== SOL_MINT || intent.amount !== lamports ||
            intent.recipient !== recipientAddress) {
          throw new Error('Rings SOL withdrawal differs from the requested gas transfer');
        }
        return approveIntent(intent);
      },
    });
  } finally {
    keys.destroy();
  }
}

/**
 * Withdraws exact USDC from a Rings balance and opens an Anchor marketplace channel in one
 * atomic v1 transaction.
 *
 * When `ephemeral` is true (`buyer !== walletKeypair.shieldedAddress().solanaAddress()`), the
 * shielded owner authorizes inside the ZK proof (`owner: walletKeypair`) while `buyer` acts as
 * the transaction `feePayer` and channel buyer, so the main wallet never appears on-chain in the
 * channel-open transaction.
 */
export async function prepareRingsFunding({
  rings,
  walletKeypair,
  buyer,
  programAddress,
  amount,
  openChannel,
  guards = [],
  ephemeral = false,
}) {
  checkAmount(amount);
  const identity = walletKeypair.shieldedAddress();
  const ownerSolana = identity.solanaAddress();
  const { client, mint } = rings;
  if (!ephemeral && ownerSolana !== buyer) {
    throw new Error('The Rings wallet must belong to the channel buyer');
  }
  if (ephemeral && ownerSolana === buyer) {
    throw new Error('Ephemeral funding requires a fresh buyer keypair distinct from the Rings wallet');
  }

  const channelInstruction = normalizeInstruction(openChannel);
  const buyerTokens = await getAssociatedTokenAddress(buyer, mint, SPL_TOKEN_PROGRAM_ID);
  checkChannelOpen(channelInstruction, programAddress, buyer, buyerTokens, mint, amount);
  const guardInstructions = guards.map((guard) => {
    const normalized = normalizeInstruction(guard);
    checkLabelGuard(normalized, programAddress, channelInstruction);
    return normalized;
  });
  const { assetId } = await requireRegisteredMint(client, mint);

  const wallet = new Wallet({ identity });
  wallet.registerAsset(assetId, mint);
  const keys = LocalKeys.fromKeypair(walletKeypair, client.proofService);
  let withdrawal;
  try {
    await syncWallet({ client, wallet, keys });
    withdrawal = await buildWithdrawalTransaction({
      client,
      wallet,
      keys,
      feePayer: buyer,
      ...(ephemeral ? { owner: walletKeypair } : {}),
      recipient: buyer,
      asset: mint,
      amount,
      splTokenProgram: SPL_TOKEN_PROGRAM_ID,
      async approve({ intent }) {
        if (intent.kind !== 'withdrawal' || intent.asset !== mint || intent.amount !== amount ||
            intent.recipient !== buyerTokens) {
          throw new Error('Rings withdrawal differs from the requested USDC deposit');
        }
        return approveIntent(intent);
      },
    });
  } finally {
    keys.destroy();
  }

  // Recompile the SDK's unsigned v1 message to put both operations in one transaction.
  assertIsTransactionWithBlockhashLifetime(withdrawal);
  const compiled = getCompiledTransactionMessageDecoder().decode(withdrawal.messageBytes);
  if (compiled.version !== 1 || Object.values(withdrawal.signatures).some(value => value !== null)) {
    throw new Error('Expected an unsigned Rings v1 transaction');
  }
  const withdrawalMessage = decompileTransactionMessage(compiled, {
    lastValidBlockHeight: withdrawal.lifetimeConstraint.lastValidBlockHeight,
  });
  if (withdrawalMessage.feePayer.address !== buyer ||
      withdrawalMessage.instructions.at(-1)?.programAddress !== SHIELDED_POOL_PROGRAM_ID) {
    throw new Error('Expected a Rings withdrawal for the channel buyer');
  }
  // Each guard runs before the channel open, so a failed guard stops the whole transaction.
  const transaction = compileTransaction(
    appendTransactionMessageInstructions([...guardInstructions, channelInstruction], withdrawalMessage),
  );
  assertIsTransactionWithinSizeLimit(transaction);
  return transaction;
}

export async function prepareRingsCashOut({ rings, walletKeypair, amount, recipient }) {
  checkAmount(amount);
  const identity = walletKeypair.shieldedAddress();
  const target = recipient ? parseShieldedRecipient(recipient) : identity;
  const { client, mint } = rings;
  await requireRegisteredMint(client, mint);
  return buildDepositTransaction({
    client,
    feePayer: identity.solanaAddress(),
    recipient: target,
    asset: mint,
    amount,
    splTokenProgram: SPL_TOKEN_PROGRAM_ID,
    createSplInterface: false,
  });
}

/**
 * Atomically reclaims unspent USDC from an expired or fully-settled channel and deposits
 * the refund directly into a shielded Ring address in one v1 transaction (1M CU budget).
 */
export async function prepareRingsReclaim({
  rings,
  feePayer,
  buyer,
  recipient,
  programAddress,
  refundAmount,
  reclaimInstruction,
  setupInstructions = [],
}) {
  checkAmount(refundAmount);
  const { client, mint } = rings;
  const buyerAddr = address(buyer);
  const payerAddr = feePayer ? address(feePayer) : buyerAddr;
  const target = parseShieldedRecipient(recipient);
  const buyerTokens = await getAssociatedTokenAddress(buyerAddr, mint, SPL_TOKEN_PROGRAM_ID);
  const normalizedSetup = validateAtaSetupInstructions(setupInstructions, payerAddr, buyerAddr, buyerTokens, mint);
  const normalizedReclaim = normalizeInstruction(reclaimInstruction);
  checkReclaimInstruction(normalizedReclaim, programAddress, buyerAddr, buyerTokens, mint);

  await requireRegisteredMint(client, mint);
  const tx = await buildDepositTransaction({
    client,
    feePayer: payerAddr,
    depositor: buyerAddr,
    recipient: target,
    asset: mint,
    amount: refundAmount,
    splTokenAccount: buyerTokens,
    splTokenProgram: SPL_TOKEN_PROGRAM_ID,
    createSplInterface: false,
    setupInstructions: [...normalizedSetup, normalizedReclaim],
  });
  return withCompoundComputeBudget(tx, payerAddr);
}

/**
 * Atomically settles a channel voucher and deposits the provider's net USDC payout directly
 * into a shielded Ring treasury address in one v1 transaction (1M CU budget).
 * Preserves strict Ed25519 precompile adjacency (`voucherInstruction` immediately before `settle`).
 */
export async function prepareRingsSettle({
  rings,
  feePayer,
  provider,
  recipient,
  programAddress,
  cumulative,
  netProviderAmount,
  voucherInstruction,
  settleInstruction,
  setupInstructions = [],
}) {
  checkAmount(cumulative);
  checkAmount(netProviderAmount);
  if (netProviderAmount > cumulative) {
    throw new Error('Net provider payout cannot exceed cumulative voucher amount');
  }
  const { client, mint } = rings;
  const providerAddr = address(provider);
  const payerAddr = feePayer ? address(feePayer) : providerAddr;
  const target = parseShieldedRecipient(recipient);
  const providerTokens = await getAssociatedTokenAddress(providerAddr, mint, SPL_TOKEN_PROGRAM_ID);
  const normalizedSetup = validateAtaSetupInstructions(setupInstructions, payerAddr, providerAddr, providerTokens, mint);
  const normalizedVoucher = normalizeInstruction(voucherInstruction);
  const normalizedSettle = normalizeInstruction(settleInstruction);

  if (normalizedVoucher.programAddress !== ED25519_PROGRAM || normalizedVoucher.accounts.length !== 0) {
    throw new Error('Voucher instruction must invoke the Ed25519 signature precompile with no accounts');
  }
  checkSettleInstruction(normalizedSettle, programAddress, providerTokens, mint, cumulative);

  await requireRegisteredMint(client, mint);
  const tx = await buildDepositTransaction({
    client,
    feePayer: payerAddr,
    depositor: providerAddr,
    recipient: target,
    asset: mint,
    amount: netProviderAmount,
    splTokenAccount: providerTokens,
    splTokenProgram: SPL_TOKEN_PROGRAM_ID,
    createSplInterface: false,
    setupInstructions: [
      ...normalizedSetup,
      normalizedVoucher,
      normalizedSettle,
    ],
  });
  return withCompoundComputeBudget(tx, payerAddr);
}

/**
 * Atomically sweeps the protocol fee vault to the treasury ATA and shields the proceeds
 * directly into the protocol treasury's Ring address in one v1 transaction (1M CU budget).
 */
export async function prepareRingsWithdrawFees({
  rings,
  feePayer,
  treasury,
  recipient,
  programAddress,
  amount,
  withdrawFeesInstruction,
  setupInstructions = [],
}) {
  checkAmount(amount);
  const { client, mint } = rings;
  const treasuryAddr = address(treasury);
  const payerAddr = feePayer ? address(feePayer) : treasuryAddr;
  const target = parseShieldedRecipient(recipient);
  const treasuryTokens = await getAssociatedTokenAddress(treasuryAddr, mint, SPL_TOKEN_PROGRAM_ID);
  const normalizedSetup = validateAtaSetupInstructions(setupInstructions, payerAddr, treasuryAddr, treasuryTokens, mint);
  const normalizedWithdraw = normalizeInstruction(withdrawFeesInstruction);
  checkWithdrawFeesInstruction(normalizedWithdraw, programAddress, treasuryTokens, mint);

  await requireRegisteredMint(client, mint);
  const tx = await buildDepositTransaction({
    client,
    feePayer: payerAddr,
    depositor: treasuryAddr,
    recipient: target,
    asset: mint,
    amount,
    splTokenAccount: treasuryTokens,
    splTokenProgram: SPL_TOKEN_PROGRAM_ID,
    createSplInterface: false,
    setupInstructions: [...normalizedSetup, normalizedWithdraw],
  });
  return withCompoundComputeBudget(tx, payerAddr);
}

/**
 * Builds a private Ring-to-Ring USDC transfer (e.g. Web2 dashboard credit top-up or single
 * private settlement) with strict intent verification (both ShieldedAddress and Solana base58)
 * before proving.
 */
export async function prepareRingsTransfer({
  rings,
  walletKeypair,
  recipient,
  amount,
  feePayer,
}) {
  checkAmount(amount);
  const identity = walletKeypair.shieldedAddress();
  const ownerSolana = identity.solanaAddress();
  const effectiveFeePayer = feePayer ? address(feePayer) : ownerSolana;
  const authorizeInProof = effectiveFeePayer !== ownerSolana;
  const target = parseShieldedRecipient(recipient);
  const { client, mint } = rings;
  const { assetId } = await requireRegisteredMint(client, mint);

  const wallet = new Wallet({ identity });
  wallet.registerAsset(assetId, mint);
  const keys = LocalKeys.fromKeypair(walletKeypair, client.proofService);
  try {
    await syncWallet({ client, wallet, keys });

    return await buildTransferTransaction({
      client,
      wallet,
      keys,
      feePayer: effectiveFeePayer,
      ...(authorizeInProof ? { owner: walletKeypair } : {}),
      recipient: target,
      asset: mint,
      amount,
      async approve({ intent }) {
        if (intent.kind !== 'transfer' || intent.asset !== mint || intent.amount !== amount) {
          throw new Error('Rings transfer intent differs from requested USDC amount');
        }
        verifyApprovedRecipient(intent.recipient, target, 'Rings transfer recipient');
        return approveIntent(intent);
      },
    });
  } finally {
    keys.destroy();
  }
}

/**
 * Builds a single shielded multi-recipient USDC transfer (1 to 15 recipients) for private
 * revenue splits across GPU hosts, model operators, and curators.
 */
export async function prepareRingsMultiTransfer({
  rings,
  walletKeypair,
  payments,
  feePayer,
}) {
  if (!Array.isArray(payments) || payments.length < 1 || payments.length > MAX_MULTI_TRANSFER_RECIPIENTS) {
    throw new Error(`Multi-transfer requires between 1 and ${MAX_MULTI_TRANSFER_RECIPIENTS} payments`);
  }
  const normalized = payments.map((p) => {
    checkAmount(p.amount);
    return { recipient: parseShieldedRecipient(p.recipient), amount: p.amount };
  });

  const identity = walletKeypair.shieldedAddress();
  const ownerSolana = identity.solanaAddress();
  const effectiveFeePayer = feePayer ? address(feePayer) : ownerSolana;
  const authorizeInProof = effectiveFeePayer !== ownerSolana;
  const { client, mint } = rings;
  const { assetId } = await requireRegisteredMint(client, mint);

  const wallet = new Wallet({ identity });
  wallet.registerAsset(assetId, mint);
  const keys = LocalKeys.fromKeypair(walletKeypair, client.proofService);
  try {
    await syncWallet({ client, wallet, keys });

    return await buildMultiTransferTransaction({
      client,
      wallet,
      keys,
      feePayer: effectiveFeePayer,
      ...(authorizeInProof ? { owner: walletKeypair } : {}),
      asset: mint,
      payments: normalized,
      async approve({ intent }) {
        if (normalized.length === 1) {
          if (intent.kind !== 'transfer' || intent.asset !== mint || intent.amount !== normalized[0].amount) {
            throw new Error('Rings split transfer differs from requested payment');
          }
          verifyApprovedRecipient(intent.recipient, normalized[0].recipient, 'Rings split recipient');
          return approveIntent(intent);
        }
        if (intent.kind !== 'multiTransfer' || intent.asset !== mint ||
            intent.payments.length !== normalized.length) {
          throw new Error('Rings multi-transfer differs from requested split');
        }
        for (let i = 0; i < normalized.length; i += 1) {
          if (intent.payments[i].amount !== normalized[i].amount) {
            throw new Error(`Rings split payment ${i} amount mismatch`);
          }
          verifyApprovedRecipient(
            intent.payments[i].recipient,
            normalized[i].recipient,
            `Rings split payment ${i} recipient`,
          );
        }
        return approveIntent(intent);
      },
    });
  } finally {
    keys.destroy();
  }
}

/**
 * Exports a strictly read-only watch/audit bundle containing the ShieldedAddress, ViewingKey,
 * and NullifierKey — NEVER the Ed25519 spending key. Safe to hand to accountants, auditors,
 * or the hosted dashboard server for private top-up verification.
 */
export function exportRingsAuditBundle(walletKeypair) {
  const identity = walletKeypair.shieldedAddress();
  const viewingKey = walletKeypair.viewingKey();
  const nullifierKey = walletKeypair.nullifierKey();
  const viewBytes = viewingKey.secretBytes();
  const nullBytes = nullifierKey.secretBytes();
  try {
    return {
      version: 1,
      readOnly: true,
      solanaAddress: identity.solanaAddress(),
      shieldedAddressHex: Buffer.from(identity.toBytes()).toString('hex'),
      viewingKeyHex: Buffer.from(viewBytes).toString('hex'),
      nullifierKeyHex: Buffer.from(nullBytes).toString('hex'),
    };
  } finally {
    viewBytes.fill(0);
    nullBytes.fill(0);
    viewingKey.destroy();
    nullifierKey.destroy();
  }
}

/**
 * Reconstructs watch-only `LocalShieldedKeys` from an exported audit bundle.
 * Explicitly rejects any bundle carrying spending key fields or missing `readOnly: true`.
 */
export async function importRingsAuditBundle(raw) {
  await initializePoseidon();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw.version !== 1 || raw.readOnly !== true) {
    throw new Error('Invalid Rings audit bundle (expected version 1 readOnly JSON)');
  }
  if ('signingKeyHex' in raw || 'secretKey' in raw || 'privateKey' in raw) {
    throw new Error('Audit bundle must not contain spending key material');
  }
  if (typeof raw.shieldedAddressHex !== 'string' || raw.shieldedAddressHex.length !== SHIELDED_ADDRESS_HEX_LEN ||
      !/^[0-9a-fA-F]+$/.test(raw.shieldedAddressHex)) {
    throw new Error('Invalid shieldedAddressHex in Rings audit bundle');
  }
  if (typeof raw.viewingKeyHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(raw.viewingKeyHex)) {
    throw new Error('Invalid viewingKeyHex in Rings audit bundle');
  }
  if (typeof raw.nullifierKeyHex !== 'string' || !/^[0-9a-fA-F]{62}$/.test(raw.nullifierKeyHex)) {
    throw new Error('Invalid nullifierKeyHex in Rings audit bundle');
  }

  const addrBuf = Uint8Array.from(Buffer.from(raw.shieldedAddressHex, 'hex'));
  const viewBuf = Uint8Array.from(Buffer.from(raw.viewingKeyHex, 'hex'));
  const nullBuf = Uint8Array.from(Buffer.from(raw.nullifierKeyHex, 'hex'));
  const identity = ShieldedAddress.fromBytes(addrBuf);
  const viewingKey = ViewingKey.fromBytes(viewBuf);
  const nullifierKey = NullifierKey.fromSecret(nullBuf);
  try {
    const keys = LocalShieldedKeys.fromKeys({
      address: identity,
      viewingKeys: [viewingKey],
      nullifierKey,
    });
    return {
      identity,
      keys,
      destroy() {
        keys.destroy();
      },
    };
  } finally {
    viewBuf.fill(0);
    nullBuf.fill(0);
    viewingKey.destroy();
    nullifierKey.destroy();
  }
}

/**
 * Syncs a read-only Rings audit wallet and returns private token balances and decrypted
 * private transaction history without ever touching a spending key.
 */
export async function inspectRingsAudit({ rings, bundle, requireSlot }) {
  const { client, mint } = rings;
  const { assetId } = await requireRegisteredMint(client, mint);
  const imported = await importRingsAuditBundle(bundle);
  try {
    const wallet = new Wallet({ identity: imported.identity });
    wallet.registerAsset(assetId, mint);
    const report = await syncWallet({
      client,
      wallet,
      keys: imported.keys,
      ...(requireSlot !== undefined ? { config: { requireSlot: BigInt(requireSlot) } } : {}),
    });
    const balances = getPrivateTokenBalances(wallet).map((b) => ({
      asset: b.mint,
      amount: b.amount.toString(),
      utxoCount: b.utxos.length,
    }));
    const transactions = getPrivateTransactions(wallet).map((tx) => ({
      signature: tx.id.signature,
      slot: tx.id.slot.toString(),
      outputIndex: tx.id.index.toString(),
      direction: tx.direction,
      kind: tx.kind,
      status: tx.status,
      asset: tx.asset,
      amount: tx.amount.toString(),
    }));
    return {
      readOnly: true,
      solanaAddress: imported.identity.solanaAddress(),
      shieldedAddressHex: Buffer.from(imported.identity.toBytes()).toString('hex'),
      syncedSlot: report.highestSlot !== undefined ? report.highestSlot.toString() : null,
      balances,
      transactions,
    };
  } finally {
    imported.destroy();
  }
}

function verifyApprovedRecipient(actualShielded, expectedTarget, label) {
  if (expectedTarget instanceof ShieldedAddress) {
    if (!bytesEqual(actualShielded.toBytes(), expectedTarget.toBytes())) {
      throw new Error(`${label} differs from requested shielded address`);
    }
  } else if (actualShielded.solanaAddress() !== expectedTarget) {
    throw new Error(`${label} differs from requested Solana address`);
  }
}

/**
 * Recompiles an unsigned v1 deposit transaction with `COMPOUND_COMPUTE_UNIT_LIMIT` (1,000,000 CU)
 * so compound `settle-rings` / `reclaim-rings` / `withdraw-fees-rings` transactions never hit
 * `buildDepositTransaction`'s hardcoded 200,000 CU default.
 */
function withCompoundComputeBudget(transaction, expectedFeePayer) {
  assertIsTransactionWithBlockhashLifetime(transaction);
  const compiled = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
  if (compiled.version !== 1 || Object.values(transaction.signatures).some((v) => v !== null)) {
    throw new Error('Expected an unsigned Rings v1 transaction');
  }
  const message = decompileTransactionMessage(compiled, {
    lastValidBlockHeight: transaction.lifetimeConstraint.lastValidBlockHeight,
  });
  if (message.feePayer.address !== expectedFeePayer) {
    throw new Error('Unexpected fee payer on compound Rings deposit transaction');
  }
  return compileUnsignedTransaction({
    feePayer: expectedFeePayer,
    lifetime: transaction.lifetimeConstraint,
    computeUnitLimit: COMPOUND_COMPUTE_UNIT_LIMIT,
    instructions: message.instructions,
  });
}

/**
 * Restricts caller-supplied `setupInstructions` on compound deposit builders to 0–1 canonical
 * idempotent Associated Token Account creation instruction for `(payer, ata, owner, mint)`.
 * Prevents arbitrary instruction splicing with `feePayer`/`depositor` signer authority.
 */
function validateAtaSetupInstructions(setupInstructions, payer, owner, expectedAta, mint) {
  if (!Array.isArray(setupInstructions) || setupInstructions.length > 1) {
    throw new Error('At most one idempotent ATA creation setup instruction is allowed');
  }
  return setupInstructions.map((raw) => {
    const ix = normalizeInstruction(raw);
    const isIdempotentCreate = ix.data.length === 1 && ix.data[0] === 1;
    if (
      ix.programAddress !== ASSOCIATED_TOKEN_PROGRAM ||
      !isIdempotentCreate ||
      ix.accounts.length !== 6 ||
      ix.accounts[0].address !== payer ||
      ix.accounts[1].address !== expectedAta ||
      ix.accounts[2].address !== owner ||
      ix.accounts[3].address !== mint ||
      ix.accounts[4].address !== SYSTEM ||
      ix.accounts[5].address !== SPL_TOKEN_PROGRAM_ID
    ) {
      throw new Error('Setup instruction must be an idempotent ATA creation for the expected owner and USDC mint');
    }
    return ix;
  });
}

async function requireRegisteredMint(client, mint) {
  const registry = await client.getAccount(await getSplAssetRegistryAddress(mint));
  const registeredAsset = registry?.owner === SHIELDED_POOL_PROGRAM_ID
    ? decodeSplAssetRegistry(registry.data)
    : undefined;
  if (registeredAsset?.mint !== mint) {
    throw new Error('USDC is not registered with Helius Privacy Rings');
  }
  return registeredAsset;
}

function normalizeInstruction(ix) {
  return {
    programAddress: ix.programAddress,
    accounts: ix.accounts.map(({ address: addr, role }) => ({ address: addr, role })),
    data: Buffer.from(ix.data),
  };
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function checkAmount(amount) {
  if (typeof amount !== 'bigint' || amount <= 0n || amount > 0xffffffffffffffffn) {
    throw new Error('Enter a positive USDC amount in base units (u64)');
  }
}

function checkChannelOpen(instruction, programAddress, buyer, buyerTokens, mint, amount) {
  const { accounts, data } = instruction;
  if (instruction.programAddress !== address(programAddress) ||
      accounts.length !== 11 ||
      accounts[1].address !== buyer || accounts[1].role !== AccountRole.WRITABLE_SIGNER ||
      accounts[5].address !== mint ||
      accounts[6].address !== buyerTokens || accounts[6].role !== AccountRole.WRITABLE ||
      accounts[8].address !== SPL_TOKEN_PROGRAM_ID ||
      data.length !== 98 || !data.subarray(0, 8).equals(OPEN_CHANNEL) || data.readBigUInt64LE(48) !== amount) {
    throw new Error('Channel open must use the same buyer, USDC mint, ATA, and funding amount');
  }
}

function checkLabelGuard(guard, programAddress, channelInstruction) {
  const { accounts, data } = guard;
  if (guard.programAddress !== address(programAddress) ||
      accounts.length !== 3 || accounts.some(({ role }) => role !== AccountRole.READONLY) ||
      accounts[0].address !== channelInstruction.accounts[0].address ||
      accounts[1].address !== channelInstruction.accounts[3].address ||
      data.length !== 9 || !data.subarray(0, 8).equals(REQUIRE_LABEL)) {
    throw new Error('Label guard must be a read-only require_label for the same config and provider as the channel open');
  }
}

function checkReclaimInstruction(instruction, programAddress, buyer, buyerTokens, mint) {
  const { accounts, data } = instruction;
  if (instruction.programAddress !== address(programAddress) ||
      accounts.length !== 6 ||
      accounts[1].address !== mint ||
      accounts[3].address !== buyer ||
      accounts[4].address !== buyerTokens || accounts[4].role !== AccountRole.WRITABLE ||
      accounts[5].address !== SPL_TOKEN_PROGRAM_ID ||
      data.length !== 8 || !data.subarray(0, 8).equals(RECLAIM_CHANNEL)) {
    throw new Error('Reclaim instruction must match the channel buyer, USDC mint, and buyer ATA');
  }
}

function checkSettleInstruction(instruction, programAddress, providerTokens, mint, cumulative) {
  const { accounts, data } = instruction;
  if (instruction.programAddress !== address(programAddress) ||
      accounts.length !== 10 ||
      accounts[1].address !== mint ||
      accounts[3].address !== providerTokens || accounts[3].role !== AccountRole.WRITABLE ||
      accounts[6].address !== SPL_TOKEN_PROGRAM_ID ||
      data.length !== 16 || !data.subarray(0, 8).equals(SETTLE_CHANNEL) ||
      data.readBigUInt64LE(8) !== cumulative) {
    throw new Error('Settle instruction must match the provider ATA, USDC mint, and cumulative voucher amount');
  }
}

function checkWithdrawFeesInstruction(instruction, programAddress, treasuryTokens, mint) {
  const { accounts, data } = instruction;
  if (instruction.programAddress !== address(programAddress) ||
      accounts.length !== 5 ||
      accounts[1].address !== mint ||
      accounts[3].address !== treasuryTokens || accounts[3].role !== AccountRole.WRITABLE ||
      accounts[4].address !== SPL_TOKEN_PROGRAM_ID ||
      data.length !== 8 || !data.subarray(0, 8).equals(WITHDRAW_FEES)) {
    throw new Error('Withdraw-fees instruction must match the treasury ATA and USDC mint');
  }
}
