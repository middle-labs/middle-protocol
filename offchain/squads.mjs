// SPDX-License-Identifier: Apache-2.0
import {
  AccountRole,
  address,
  appendTransactionMessageInstructions,
  compileTransaction,
  createTransactionMessage,
  getAddressDecoder,
  getAddressEncoder,
  getBase64EncodedWireTransaction,
  getProgramDerivedAddress,
  setTransactionMessageFeePayer,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransaction,
} from '@solana/kit';
import { setTimeout as delay } from 'node:timers/promises';

export const SQUADS_PROGRAM_ID = address('SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf');
export const SYSTEM_PROGRAM_ID = address('11111111111111111111111111111111');
export const PERMISSIONS_ALL = 7;

const MULTISIG_CREATE_V2_DISC = Buffer.from([50, 221, 199, 93, 40, 245, 139, 233]);
const VAULT_TRANSACTION_CREATE_DISC = Buffer.from([48, 250, 78, 168, 208, 226, 218, 211]);
const PROPOSAL_CREATE_DISC = Buffer.from([220, 60, 73, 224, 30, 108, 79, 159]);
const PROPOSAL_APPROVE_DISC = Buffer.from([144, 37, 164, 136, 188, 216, 42, 248]);
const VAULT_TRANSACTION_EXECUTE_DISC = Buffer.from([194, 8, 161, 87, 153, 164, 25, 171]);

const PROGRAM_CONFIG_ACCOUNT_DISC = Buffer.from('c4d25ae790958c3f', 'hex');
const MULTISIG_ACCOUNT_DISC = Buffer.from('e07479ba44a14fec', 'hex');

const addressEncoder = getAddressEncoder();
const addressDecoder = getAddressDecoder();

const addressBytes = (value) => Buffer.from(addressEncoder.encode(address(value)));

function u16LE(value) {
  const buf = Buffer.alloc(2);
  buf.writeUInt16LE(value, 0);
  return buf;
}

function u32LE(value) {
  const buf = Buffer.alloc(4);
  buf.writeUInt32LE(value, 0);
  return buf;
}

function u64LE(value) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(value), 0);
  return buf;
}

function optionPubkey(value) {
  if (!value) return Buffer.from([0]);
  return Buffer.concat([Buffer.from([1]), addressBytes(value)]);
}

function optionString(value) {
  if (value === null || value === undefined) return Buffer.from([0]);
  const text = Buffer.from(String(value), 'utf8');
  return Buffer.concat([Buffer.from([1]), u32LE(text.length), text]);
}

async function derivePda(programId, seeds) {
  const [derived] = await getProgramDerivedAddress({
    programAddress: address(programId),
    seeds: seeds.map((s) => (typeof s === 'string' ? Buffer.from(s, 'utf8') : s)),
  });
  return derived;
}

export const squadsProgramConfigPda = (programId = SQUADS_PROGRAM_ID) =>
  derivePda(programId, ['multisig', 'program_config']);

export const squadsMultisigPda = (createKey, programId = SQUADS_PROGRAM_ID) =>
  derivePda(programId, ['multisig', 'multisig', addressBytes(createKey)]);

export const squadsVaultPda = (multisig, vaultIndex = 0, programId = SQUADS_PROGRAM_ID) => {
  if (!Number.isInteger(vaultIndex) || vaultIndex < 0 || vaultIndex > 255) {
    throw new RangeError('vaultIndex must be an integer between 0 and 255');
  }
  return derivePda(programId, ['multisig', addressBytes(multisig), 'vault', Buffer.from([vaultIndex])]);
};

export const squadsTransactionPda = (multisig, transactionIndex, programId = SQUADS_PROGRAM_ID) =>
  derivePda(programId, ['multisig', addressBytes(multisig), 'transaction', u64LE(transactionIndex)]);

export const squadsProposalPda = (multisig, transactionIndex, programId = SQUADS_PROGRAM_ID) =>
  derivePda(programId, ['multisig', addressBytes(multisig), 'transaction', u64LE(transactionIndex), 'proposal']);

export function decodeSquadsProgramConfig(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length < 80 || !buf.subarray(0, 8).equals(PROGRAM_CONFIG_ACCOUNT_DISC)) {
    throw new Error('Invalid Squads ProgramConfig account data');
  }
  return {
    authority: addressDecoder.decode(buf.subarray(8, 40)),
    creationFee: buf.readBigUInt64LE(40),
    treasury: addressDecoder.decode(buf.subarray(48, 80)),
  };
}

export function decodeSquadsMultisig(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length < 100 || !buf.subarray(0, 8).equals(MULTISIG_ACCOUNT_DISC)) {
    throw new Error('Invalid Squads Multisig account data');
  }
  const createKey = addressDecoder.decode(buf.subarray(8, 40));
  const configAuthority = addressDecoder.decode(buf.subarray(40, 72));
  const threshold = buf.readUInt16LE(72);
  const timeLock = buf.readUInt32LE(74);
  const transactionIndex = buf.readBigUInt64LE(78);
  const staleTransactionIndex = buf.readBigUInt64LE(86);
  let offset = 94;
  const hasRentCollector = buf[offset++];
  let rentCollector = null;
  if (hasRentCollector === 1) {
    if (buf.length < offset + 32) throw new Error('Truncated Multisig rentCollector');
    rentCollector = addressDecoder.decode(buf.subarray(offset, offset + 32));
    offset += 32;
  } else if (hasRentCollector !== 0) {
    throw new Error('Invalid Multisig rentCollector tag');
  }
  const bump = buf[offset++];
  const memberCount = buf.readUInt32LE(offset);
  offset += 4;
  if (buf.length < offset + memberCount * 33) {
    throw new Error('Truncated Multisig members list');
  }
  const members = [];
  for (let i = 0; i < memberCount; i++) {
    const key = addressDecoder.decode(buf.subarray(offset, offset + 32));
    const permissions = buf[offset + 32];
    members.push({ key, permissions });
    offset += 33;
  }
  return {
    createKey,
    configAuthority,
    threshold,
    timeLock,
    transactionIndex,
    staleTransactionIndex,
    rentCollector,
    bump,
    members,
  };
}

const isSignerRole = (role) => role === AccountRole.READONLY_SIGNER || role === AccountRole.WRITABLE_SIGNER;
const isWritableRole = (role) => role === AccountRole.WRITABLE || role === AccountRole.WRITABLE_SIGNER;

/**
 * Compiles inner instructions into Squads v4 `VaultTransactionMessage` bytes and computes the
 * ordered `remainingAccounts` for `vaultTransactionExecute` (downgrading `vaultPda` to non-signer
 * while keeping any distinct external fee/rent payer as a signer).
 */
export function compileVaultTransactionMessage(instructions, vaultPda) {
  if (!Array.isArray(instructions) || instructions.length === 0) {
    throw new Error('At least one instruction is required');
  }
  const vault = address(vaultPda);
  const metaMap = new Map();
  const touch = (pubkey, isSigner, isWritable) => {
    const key = address(pubkey);
    const prev = metaMap.get(key);
    if (prev) {
      prev.isSigner = prev.isSigner || isSigner;
      prev.isWritable = prev.isWritable || isWritable;
    } else {
      metaMap.set(key, { pubkey: key, isSigner, isWritable });
    }
  };

  for (const ix of instructions) {
    for (const acc of ix.accounts ?? []) {
      touch(acc.address, isSignerRole(acc.role), isWritableRole(acc.role));
    }
    touch(ix.programAddress, false, false);
  }

  const writableSigners = [];
  const readonlySigners = [];
  const writableNonSigners = [];
  const readonlyNonSigners = [];
  for (const entry of metaMap.values()) {
    if (entry.isSigner && entry.isWritable) writableSigners.push(entry);
    else if (entry.isSigner) readonlySigners.push(entry);
    else if (entry.isWritable) writableNonSigners.push(entry);
    else readonlyNonSigners.push(entry);
  }

  const ordered = [
    ...writableSigners,
    ...readonlySigners,
    ...writableNonSigners,
    ...readonlyNonSigners,
  ];
  if (ordered.length > 255) throw new Error('Too many accounts for VaultTransactionMessage');
  if (instructions.length > 255) {
    throw new RangeError('Too many instructions for VaultTransactionMessage (max 255)');
  }
  const indexOf = new Map(ordered.map((entry, idx) => [entry.pubkey, idx]));

  const numSigners = writableSigners.length + readonlySigners.length;
  const numWritableSigners = writableSigners.length;
  const numWritableNonSigners = writableNonSigners.length;

  const chunks = [
    Buffer.from([numSigners, numWritableSigners, numWritableNonSigners, ordered.length]),
    ...ordered.map((entry) => addressBytes(entry.pubkey)),
    Buffer.from([instructions.length]),
  ];

  for (const ix of instructions) {
    const programIdIndex = indexOf.get(address(ix.programAddress));
    const accountIndexes = (ix.accounts ?? []).map((acc) => indexOf.get(address(acc.address)));
    if (accountIndexes.length > 255) {
      throw new RangeError('Too many instruction account indexes for VaultTransactionMessage (max 255)');
    }
    const data = Buffer.from(ix.data ?? []);
    if (data.length > 65535) throw new Error('Instruction data exceeds u16 length');
    chunks.push(
      Buffer.from([programIdIndex, accountIndexes.length, ...accountIndexes]),
      u16LE(data.length),
      data,
    );
  }
  // addressTableLookups: SmallVec<u8, ...> (empty)
  chunks.push(Buffer.from([0]));

  const remainingAccounts = ordered.map((entry) => {
    const signer = entry.isSigner && entry.pubkey !== vault;
    const role = signer
      ? (entry.isWritable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER)
      : (entry.isWritable ? AccountRole.WRITABLE : AccountRole.READONLY);
    return { address: entry.pubkey, role };
  });

  return {
    messageBytes: Buffer.concat(chunks),
    accountKeys: ordered.map((entry) => entry.pubkey),
    remainingAccounts,
    numSigners,
    numWritableSigners,
    numWritableNonSigners,
  };
}

export function multisigCreateV2Instruction({
  programConfig,
  treasury,
  multisig,
  createKey,
  creator,
  configAuthority = null,
  threshold,
  members,
  timeLock = 0,
  rentCollector = null,
  memo = null,
  programId = SQUADS_PROGRAM_ID,
}) {
  if (!Array.isArray(members) || members.length === 0) {
    throw new Error('At least one multisig member is required');
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > members.length) {
    throw new Error('Invalid multisig threshold');
  }
  const memberChunks = members.map((member) => {
    const key = typeof member === 'string' ? member : member.key;
    const permissions = typeof member === 'string' ? PERMISSIONS_ALL : (member.permissions ?? PERMISSIONS_ALL);
    return Buffer.concat([addressBytes(key), Buffer.from([permissions])]);
  });
  const data = Buffer.concat([
    MULTISIG_CREATE_V2_DISC,
    optionPubkey(configAuthority),
    u16LE(threshold),
    u32LE(members.length),
    ...memberChunks,
    u32LE(timeLock),
    optionPubkey(rentCollector),
    optionString(memo),
  ]);
  return {
    programAddress: address(programId),
    accounts: [
      { address: address(programConfig), role: AccountRole.READONLY },
      { address: address(treasury), role: AccountRole.WRITABLE },
      { address: address(multisig), role: AccountRole.WRITABLE },
      { address: address(createKey), role: AccountRole.READONLY_SIGNER },
      { address: address(creator), role: AccountRole.WRITABLE_SIGNER },
      { address: SYSTEM_PROGRAM_ID, role: AccountRole.READONLY },
    ],
    data,
  };
}

export function vaultTransactionCreateInstruction({
  multisig,
  transaction,
  creator,
  rentPayer = creator,
  vaultIndex = 0,
  ephemeralSigners = 0,
  transactionMessage,
  memo = null,
  programId = SQUADS_PROGRAM_ID,
}) {
  const msgBytes = Buffer.isBuffer(transactionMessage) ? transactionMessage : Buffer.from(transactionMessage);
  const data = Buffer.concat([
    VAULT_TRANSACTION_CREATE_DISC,
    Buffer.from([vaultIndex, ephemeralSigners]),
    u32LE(msgBytes.length),
    msgBytes,
    optionString(memo),
  ]);
  return {
    programAddress: address(programId),
    accounts: [
      { address: address(multisig), role: AccountRole.WRITABLE },
      { address: address(transaction), role: AccountRole.WRITABLE },
      { address: address(creator), role: AccountRole.READONLY_SIGNER },
      { address: address(rentPayer), role: AccountRole.WRITABLE_SIGNER },
      { address: SYSTEM_PROGRAM_ID, role: AccountRole.READONLY },
    ],
    data,
  };
}

export function proposalCreateInstruction({
  multisig,
  proposal,
  creator,
  rentPayer = creator,
  transactionIndex,
  draft = false,
  programId = SQUADS_PROGRAM_ID,
}) {
  const data = Buffer.concat([
    PROPOSAL_CREATE_DISC,
    u64LE(transactionIndex),
    Buffer.from([draft ? 1 : 0]),
  ]);
  return {
    programAddress: address(programId),
    accounts: [
      { address: address(multisig), role: AccountRole.READONLY },
      { address: address(proposal), role: AccountRole.WRITABLE },
      { address: address(creator), role: AccountRole.READONLY_SIGNER },
      { address: address(rentPayer), role: AccountRole.WRITABLE_SIGNER },
      { address: SYSTEM_PROGRAM_ID, role: AccountRole.READONLY },
    ],
    data,
  };
}

export function proposalApproveInstruction({
  multisig,
  member,
  proposal,
  memo = null,
  programId = SQUADS_PROGRAM_ID,
}) {
  return {
    programAddress: address(programId),
    accounts: [
      { address: address(multisig), role: AccountRole.READONLY },
      { address: address(member), role: AccountRole.WRITABLE_SIGNER },
      { address: address(proposal), role: AccountRole.WRITABLE },
    ],
    data: Buffer.concat([PROPOSAL_APPROVE_DISC, optionString(memo)]),
  };
}

export function vaultTransactionExecuteInstruction({
  multisig,
  proposal,
  transaction,
  member,
  remainingAccounts = [],
  programId = SQUADS_PROGRAM_ID,
}) {
  return {
    programAddress: address(programId),
    accounts: [
      { address: address(multisig), role: AccountRole.READONLY },
      { address: address(proposal), role: AccountRole.WRITABLE },
      { address: address(transaction), role: AccountRole.READONLY },
      { address: address(member), role: AccountRole.READONLY_SIGNER },
      ...remainingAccounts,
    ],
    data: Buffer.from(VAULT_TRANSACTION_EXECUTE_DISC),
  };
}

function uniqueSignersFor(instructions, feePayer, availableSigners) {
  const byAddress = new Map(availableSigners.map((s) => [s.address, s]));
  const needed = new Set([feePayer.address]);
  for (const ix of instructions) {
    for (const acc of ix.accounts ?? []) {
      if (isSignerRole(acc.role)) needed.add(acc.address);
    }
  }
  const resolved = [];
  for (const addr of needed) {
    const signer = byAddress.get(addr);
    if (!signer) throw new Error(`Missing signer for required address ${addr}`);
    resolved.push(signer);
  }
  return resolved;
}

const safeJson = (value) => JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? v.toString() : v));

export async function withRateLimitRetry(fn, attempts = 6, initialBackoffMs = 800) {
  let backoffMs = initialBackoffMs;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      const msg = String(err?.message ?? '');
      const status = err?.context?.statusCode ?? err?.cause?.context?.statusCode ?? err?.statusCode ?? err?.status;
      if (i < attempts - 1 && (status === 429 || msg.includes('429') || msg.includes('Too Many Requests'))) {
        await delay(backoffMs);
        backoffMs = Math.min(backoffMs * 2, 10_000);
        continue;
      }
      throw err;
    }
  }
}

export async function sendAndConfirmInstructions(rpc, instructions, feePayer, availableSigners, {
  commitment = 'confirmed',
  finalTimeoutMs = 90_000,
} = {}) {
  const { value: lifetime } = await withRateLimitRetry(() =>
    rpc.getLatestBlockhash({ commitment }).send({ abortSignal: AbortSignal.timeout(10_000) }),
  );
  const msg = setTransactionMessageLifetimeUsingBlockhash(
    lifetime,
    setTransactionMessageFeePayer(
      feePayer.address,
      appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 })),
    ),
  );
  const compiled = compileTransaction(msg);
  const signers = uniqueSignersFor(instructions, feePayer, availableSigners);
  const signed = await signTransaction(signers.map((s) => s.keyPair), compiled);
  const wire = getBase64EncodedWireTransaction(signed);
  let signature;
  try {
    signature = await withRateLimitRetry(() =>
      rpc.sendTransaction(wire, {
        encoding: 'base64',
        preflightCommitment: commitment,
      }).send({ abortSignal: AbortSignal.timeout(15_000) }),
    );
  } catch (err) {
    const logs = err?.context?.logs ?? err?.cause?.context?.logs;
    if (logs) {
      throw new Error(`${err.message}: ${safeJson(logs)}`);
    }
    throw err;
  }

  const deadline = Date.now() + finalTimeoutMs;
  while (Date.now() < deadline) {
    await delay(1500);
    const { value: [status] } = await withRateLimitRetry(() =>
      rpc.getSignatureStatuses([signature]).send({ abortSignal: AbortSignal.timeout(10_000) }),
    );
    if (status?.err) {
      throw new Error(`Transaction ${signature} failed: ${safeJson(status.err)}`);
    }
    if (status?.confirmationStatus === 'finalized' || (commitment === 'confirmed' && status?.confirmationStatus === 'confirmed')) {
      return signature;
    }
    if (!status) {
      const height = await withRateLimitRetry(() =>
        rpc.getBlockHeight({ commitment }).send({ abortSignal: AbortSignal.timeout(10_000) }),
      );
      if (height > compiled.lifetimeConstraint.lastValidBlockHeight) {
        throw new Error(`Blockhash expired for transaction ${signature}`);
      }
    }
  }
  throw new Error(`Confirmation timeout for transaction ${signature}`);
}

export async function simulateInstructions(rpc, instructions, feePayerAddress, { commitment = 'confirmed' } = {}) {
  const { value: lifetime } = await withRateLimitRetry(() =>
    rpc.getLatestBlockhash({ commitment }).send({ abortSignal: AbortSignal.timeout(10_000) }),
  );
  const msg = setTransactionMessageLifetimeUsingBlockhash(
    lifetime,
    setTransactionMessageFeePayer(
      address(feePayerAddress),
      appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 })),
    ),
  );
  const compiled = compileTransaction(msg);
  const wire = getBase64EncodedWireTransaction(compiled);
  const { value } = await withRateLimitRetry(() =>
    rpc.simulateTransaction(wire, {
      encoding: 'base64',
      sigVerify: false,
      commitment,
    }).send({ abortSignal: AbortSignal.timeout(15_000) }),
  );
  if (value.err) {
    throw new Error(`Simulation failed: ${safeJson(value.err)} logs=${safeJson(value.logs ?? [])}`);
  }
  return value;
}

function formatExportInstruction(ix) {
  return {
    programId: ix.programAddress,
    accounts: ix.accounts.map(({ address: pubkey, role }) => ({
      pubkey,
      isSigner: isSignerRole(role),
      isWritable: isWritableRole(role),
    })),
    dataBase64: Buffer.from(ix.data).toString('base64'),
    dataHex: Buffer.from(ix.data).toString('hex'),
  };
}

/**
 * Executes a batch of instructions through a 2-of-N Squads v4 multisig (`multisigPda`, `vaultPda`),
 * or exports/simulates the Squads v4 proposal + execution payload.
 */
export async function executeViaSquadsMultisig({
  rpc,
  multisigPda,
  vaultPda,
  instructions,
  signers = [],
  feePayer,
  creatorAddress,
  approverAddresses,
  vaultIndex = 0,
  programId = SQUADS_PROGRAM_ID,
  simulateOnly = false,
  exportTx = false,
  transactionIndexOffset = 0n,
  transactionIndexOverride = undefined,
  summary = {},
  commitment = 'confirmed',
}) {
  const msAddr = address(multisigPda);
  const vaultAddr = address(vaultPda);
  const { value: rawMs } = await withRateLimitRetry(() =>
    rpc.getAccountInfo(msAddr, { encoding: 'base64', commitment }).send({ abortSignal: AbortSignal.timeout(10_000) }),
  );
  if (!rawMs) throw new Error(`Squads Multisig account ${msAddr} not found`);
  const multisig = decodeSquadsMultisig(Buffer.from(rawMs.data[0], 'base64'));
  const offset = BigInt(transactionIndexOffset);
  if (offset < 0n) {
    throw new RangeError('transactionIndexOffset must be non-negative');
  }
  const txIndex = transactionIndexOverride !== undefined && transactionIndexOverride !== null
    ? BigInt(transactionIndexOverride)
    : multisig.transactionIndex + 1n + offset;
  if (txIndex < 0n) {
    throw new RangeError('transactionIndexOverride must be non-negative');
  }

  const [transactionPda, proposalPda] = await Promise.all([
    squadsTransactionPda(msAddr, txIndex, programId),
    squadsProposalPda(msAddr, txIndex, programId),
  ]);
  const compiled = compileVaultTransactionMessage(instructions, vaultAddr);

  const s1 = signers[0];
  const s2 = signers[1];
  const creator = creatorAddress ? address(creatorAddress) : (s1?.address ?? multisig.members[0]?.key);
  const approver2 = approverAddresses?.[1] ? address(approverAddresses[1]) : (s2?.address ?? multisig.members[1]?.key);
  const payerAddr = feePayer?.address ?? s1?.address ?? creator;

  const txCreateIx = vaultTransactionCreateInstruction({
    multisig: msAddr,
    transaction: transactionPda,
    creator,
    rentPayer: payerAddr,
    vaultIndex,
    transactionMessage: compiled.messageBytes,
    programId,
  });
  const propCreateIx = proposalCreateInstruction({
    multisig: msAddr,
    proposal: proposalPda,
    creator,
    rentPayer: payerAddr,
    transactionIndex: txIndex,
    programId,
  });
  const approve1Ix = proposalApproveInstruction({
    multisig: msAddr,
    member: creator,
    proposal: proposalPda,
    programId,
  });
  const approve2Ix = proposalApproveInstruction({
    multisig: msAddr,
    member: approver2,
    proposal: proposalPda,
    programId,
  });
  const execIx = vaultTransactionExecuteInstruction({
    multisig: msAddr,
    proposal: proposalPda,
    transaction: transactionPda,
    member: creator,
    remainingAccounts: compiled.remainingAccounts,
    programId,
  });

  if (exportTx) {
    return {
      format: 'untethered-squads-proposal-v1',
      squadsProgramId: programId,
      multisigPda: msAddr,
      vaultPda: vaultAddr,
      vaultIndex,
      transactionIndex: txIndex.toString(),
      transactionPda,
      proposalPda,
      summary,
      innerInstructions: instructions.map(formatExportInstruction),
      squadsSteps: {
        vaultTransactionCreate: formatExportInstruction(txCreateIx),
        proposalCreate: formatExportInstruction(propCreateIx),
        proposalApprove1: formatExportInstruction(approve1Ix),
        proposalApprove2: formatExportInstruction(approve2Ix),
        vaultTransactionExecute: formatExportInstruction(execIx),
      },
    };
  }

  if (simulateOnly) {
    const sim = await simulateInstructions(rpc, [txCreateIx, propCreateIx, approve1Ix], payerAddr, { commitment });
    return {
      simulated: true,
      multisigPda: msAddr,
      vaultPda: vaultAddr,
      transactionIndex: txIndex.toString(),
      transactionPda,
      proposalPda,
      unitsConsumed: sim.unitsConsumed?.toString?.() ?? String(sim.unitsConsumed ?? 0),
      summary,
    };
  }

  if (!s1 || !s2) {
    throw new Error('At least 2 signers are required for live Squads execution');
  }
  const payer = feePayer ?? s1;
  const available = Array.from(new Map([s1, s2, payer].map((s) => [s.address, s])).values());

  // Check if [txCreateIx, propCreateIx, approve1Ix] fits in one Solana packet; split if needed.
  const { value: dummyBlockhash } = await withRateLimitRetry(() =>
    rpc.getLatestBlockhash({ commitment }).send({ abortSignal: AbortSignal.timeout(10_000) }),
  );
  const testBatch = compileTransaction(setTransactionMessageLifetimeUsingBlockhash(
    dummyBlockhash,
    setTransactionMessageFeePayer(
      payer.address,
      appendTransactionMessageInstructions([txCreateIx, propCreateIx, approve1Ix], createTransactionMessage({ version: 0 })),
    ),
  ));
  const batchWireLen = Buffer.from(getBase64EncodedWireTransaction(testBatch), 'base64').length;

  const signatures = [];
  if (batchWireLen <= 1180) {
    signatures.push(await sendAndConfirmInstructions(
      rpc, [txCreateIx, propCreateIx, approve1Ix], payer, available, { commitment },
    ));
  } else {
    signatures.push(await sendAndConfirmInstructions(rpc, [txCreateIx], payer, available, { commitment }));
    signatures.push(await sendAndConfirmInstructions(rpc, [propCreateIx, approve1Ix], payer, available, { commitment }));
  }

  signatures.push(await sendAndConfirmInstructions(
    rpc, [approve2Ix, execIx], payer, available, { commitment: 'finalized' },
  ));

  return {
    executed: true,
    multisigPda: msAddr,
    vaultPda: vaultAddr,
    transactionIndex: txIndex.toString(),
    transactionPda,
    proposalPda,
    signatures,
    summary,
  };
}
