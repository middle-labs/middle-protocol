import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { ShieldedKeypair, SHIELDED_POOL_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, USER_REGISTRY_PROGRAM_ID, initializePoseidon } from '@heliuslabs/spr';
import { getAssociatedTokenAddress, getSplAssetRegistryAddress, getTreeAddress } from '@heliuslabs/spr/addresses';
import { compileUnsignedTransaction, encodeOutputData, encodeProofless } from '@heliuslabs/spr/internal';
import { EncryptedScheme, depositBlinding, ownerUtxoHash } from '@heliuslabs/spr/transaction';
import { AccountRole, address, decompileTransactionMessage, getCompiledTransactionMessageDecoder } from '@solana/kit';
import {
  ED25519_PROGRAM,
  RINGS_USDC,
  connectRings,
  exportRingsAuditBundle,
  importRingsAuditBundle,
  inspectRingsAudit,
  parseShieldedRecipient,
  prepareRingsCashOut,
  prepareRingsFunding,
  prepareRingsGasWithdrawal,
  prepareRingsMultiTransfer,
  prepareRingsReclaim,
  prepareRingsRegistration,
  prepareRingsSettle,
  prepareRingsTransfer,
  prepareRingsWithdrawFees,
  settlementNetProviderAmount,
} from './rings.mjs';

const mint = RINGS_USDC.devnet;
const registry = {
  owner: SHIELDED_POOL_PROGRAM_ID,
  // Circle devnet USDC registry account returned by the official Solana RPC.
  data: Buffer.from('BQAAAAAAAAA7RCyzkSFX8TqTPQE0KC0DK1/+zQGi2/G3eQYI3wAupzsAAAAAAAAA', 'base64'),
};
const lifetime = { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 2n };

function decompile(transaction) {
  const compiled = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
  assert.equal(compiled.version, 1);
  assert.ok(Object.values(transaction.signatures).every(value => value === null));
  return decompileTransactionMessage(compiled, { lastValidBlockHeight: lifetime.lastValidBlockHeight });
}

async function channelOpen(buyer, amount) {
  const programAddress = address('BjoXGiBgYuVudGHFAzAcMoGxCUxCjj5i8UvzjdqRLj1q');
  const buyerTokens = await getAssociatedTokenAddress(buyer, mint, SPL_TOKEN_PROGRAM_ID);
  const data = Buffer.alloc(98);
  createHash('sha256').update('global:open_channel').digest().copy(data, 0, 0, 8);
  data.writeBigUInt64LE(amount, 48);
  const accounts = Array.from({ length: 11 }, () => ({ address: buyer, role: AccountRole.READONLY }));
  accounts[1].role = AccountRole.WRITABLE_SIGNER;
  accounts[5].address = mint;
  accounts[6] = { address: buyerTokens, role: AccountRole.WRITABLE };
  accounts[8].address = SPL_TOKEN_PROGRAM_ID;
  return { programAddress, data, accounts };
}

test('Rings builds an unsigned v1 USDC deposit from the same owner\'s ATA', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const owner = walletKeypair.shieldedAddress().solanaAddress();
    const registryAddress = await getSplAssetRegistryAddress(mint);
    const client = {
      tree: '11111111111111111111111111111111',
      async getAccount(account) {
        assert.equal(account, registryAddress);
        return registry;
      },
      async getLatestBlockhash() { return lifetime; },
    };
    const transaction = await prepareRingsCashOut({ rings: { client, mint }, walletKeypair, amount: 2_000_000n });
    const message = decompile(transaction);
    const [instruction] = message.instructions;
    assert.equal(message.feePayer.address, owner);
    assert.equal(message.instructions.length, 1);
    assert.equal(instruction.programAddress, SHIELDED_POOL_PROGRAM_ID);
    const source = await getAssociatedTokenAddress(owner, mint, SPL_TOKEN_PROGRAM_ID);
    assert.ok(instruction.accounts.some(account => account.address === source && account.role === AccountRole.WRITABLE));
    assert.ok(instruction.accounts.some(account => account.address === SPL_TOKEN_PROGRAM_ID));
  } finally {
    walletKeypair.destroy();
  }
});

test('a mismatched original deposit amount and mint registration stop Rings funding before proving', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const buyer = walletKeypair.shieldedAddress().solanaAddress();
    const openChannel = await channelOpen(buyer, 2_000_000n);
    let rpcReads = 0;
    const client = { async getAccount() { rpcReads++; return { ...registry, owner: buyer }; } };
    const params = { rings: { client, mint }, walletKeypair, buyer, programAddress: openChannel.programAddress, openChannel };
    await assert.rejects(prepareRingsFunding({ ...params, amount: 1_000_000n }), /same buyer, USDC mint, ATA, and funding amount/);
    assert.equal(rpcReads, 0);
    await assert.rejects(prepareRingsFunding({ ...params, amount: 2_000_000n }), /USDC is not registered/);
    assert.equal(rpcReads, 1);
  } finally {
    walletKeypair.destroy();
  }
});

test('the SDK authorizes an exact USDC withdrawal and the Anchor open is appended to its v1 message', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const wallet = walletKeypair.shieldedAddress();
    const buyer = wallet.solanaAddress();
    const amount = 2_000_000n;
    const openChannel = await channelOpen(buyer, amount);
    const tree = await getTreeAddress(0);
    const leafIndex = 5n;
    const deposit = {
      owner: wallet.ownerHash(), blinding: depositBlinding(tree, leafIndex), asset: mint, amount: 4_000_000n,
    };
    const outputSlot = {
      viewTag: wallet.confidentialViewTag(),
      payload: encodeOutputData(EncryptedScheme.proofless, encodeProofless(deposit)),
      outputContext: { tree, leafIndex, hash: ownerUtxoHash({ ...deposit, treeId: 0 }) },
    };
    const slot = 1n;
    const signature = '1'.repeat(64);
    const empty = { context: { slot }, data: [], paginationToken: null };
    const client = {
      proofDataSource: 'prover',
      proofService: {
        prove() { assert.fail('unexpected prover request'); },
        proveMerge() { assert.fail('unexpected merge prover request'); },
      },
      async getAccount() { return registry; },
      async getShieldedTransactionsByTags() { return empty; },
      async getShieldedTransactionsByNullifiers() { return empty; },
      async getEncryptedUtxosByTags() {
        return { ...empty, data: [{ slot, signature, outputs: [{ slot, txSignature: signature, outputSlot }] }] };
      },
      async assembleAuthorizedPrivateTransaction({ feePayer }) {
        // The SDK has selected the note and checked the economics. Stand in for the live prover and assembly.
        return compileUnsignedTransaction({
          feePayer, lifetime, computeUnitLimit: 1_000_000,
          instructions: [{ programAddress: SHIELDED_POOL_PROGRAM_ID, accounts: [], data: Uint8Array.of(2) }],
        });
      },
    };
    const transaction = await prepareRingsFunding({
      rings: { client, mint }, walletKeypair, buyer, programAddress: openChannel.programAddress, amount, openChannel,
    });
    const message = decompile(transaction);
    assert.deepEqual(message.instructions.map(ix => ix.programAddress), [SHIELDED_POOL_PROGRAM_ID, openChannel.programAddress]);
    assert.deepEqual(Buffer.from(message.instructions.at(-1).data), openChannel.data);
    assert.equal(message.config.computeUnitLimit, 1_000_000);
    assert.equal(transaction.lifetimeConstraint.lastValidBlockHeight, lifetime.lastValidBlockHeight);
  } finally {
    walletKeypair.destroy();
  }
});

test('Rings creates unsigned registration instructions for a user-controlled wallet', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const client = { async getAccount() {}, async getLatestBlockhash() { return lifetime; } };
    const transaction = await prepareRingsRegistration({ rings: { client, mint }, walletKeypair });
    const message = decompile(transaction);
    assert.equal(message.feePayer.address, walletKeypair.shieldedAddress().solanaAddress());
    assert.equal(message.instructions[0].programAddress, USER_REGISTRY_PROGRAM_ID);
  } finally {
    walletKeypair.destroy();
  }
});

test('Rings connections use the requested supported network and require an API key', async () => {
  await assert.rejects(connectRings({ network: 'localnet', apiKey: 'unused' }), /Helius API key/);
  await assert.rejects(connectRings({ apiKey: '' }), /Helius API key/);
  const rings = await connectRings({ apiKey: 'test-only' });
  assert.equal(rings.network, 'devnet');
  assert.equal(rings.mint, mint);
  assert.equal(rings.client.commitment, 'finalized');
  assert.equal(rings.client.proofDataSource, 'prover');
});

const REQUIRE_LABEL = createHash('sha256').update('global:require_label').digest().subarray(0, 8);

function labelGuard(openChannel, label, overrides = {}) {
  const data = Buffer.alloc(9);
  REQUIRE_LABEL.copy(data);
  data[8] = label;
  return {
    programAddress: openChannel.programAddress,
    accounts: [
      { address: openChannel.accounts[0].address, role: AccountRole.READONLY },
      { address: openChannel.accounts[3].address, role: AccountRole.READONLY },
      { address: mint, role: AccountRole.READONLY },
    ],
    data,
    ...overrides,
  };
}

test('label guards run before the channel open in the same Rings transaction', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const wallet = walletKeypair.shieldedAddress();
    const buyer = wallet.solanaAddress();
    const amount = 2_000_000n;
    const openChannel = await channelOpen(buyer, amount);
    const tree = await getTreeAddress(0);
    const leafIndex = 5n;
    const deposit = {
      owner: wallet.ownerHash(), blinding: depositBlinding(tree, leafIndex), asset: mint, amount: 4_000_000n,
    };
    const outputSlot = {
      viewTag: wallet.confidentialViewTag(),
      payload: encodeOutputData(EncryptedScheme.proofless, encodeProofless(deposit)),
      outputContext: { tree, leafIndex, hash: ownerUtxoHash({ ...deposit, treeId: 0 }) },
    };
    const slot = 1n;
    const signature = '1'.repeat(64);
    const empty = { context: { slot }, data: [], paginationToken: null };
    const client = {
      proofDataSource: 'prover',
      proofService: { prove() { assert.fail('unexpected prover request'); }, proveMerge() { assert.fail('unexpected merge prover request'); } },
      async getAccount() { return registry; },
      async getShieldedTransactionsByTags() { return empty; },
      async getShieldedTransactionsByNullifiers() { return empty; },
      async getEncryptedUtxosByTags() {
        return { ...empty, data: [{ slot, signature, outputs: [{ slot, txSignature: signature, outputSlot }] }] };
      },
      async assembleAuthorizedPrivateTransaction({ feePayer }) {
        return compileUnsignedTransaction({
          feePayer, lifetime, computeUnitLimit: 1_000_000,
          instructions: [{ programAddress: SHIELDED_POOL_PROGRAM_ID, accounts: [], data: Uint8Array.of(2) }],
        });
      },
    };
    const guards = [labelGuard(openChannel, 0), labelGuard(openChannel, 3)];
    const transaction = await prepareRingsFunding({
      rings: { client, mint }, walletKeypair, buyer, programAddress: openChannel.programAddress, amount, openChannel, guards,
    });
    const message = decompile(transaction);
    const { programAddress } = openChannel;
    assert.deepEqual(message.instructions.map(ix => ix.programAddress),
      [SHIELDED_POOL_PROGRAM_ID, programAddress, programAddress, programAddress]);
    assert.deepEqual(message.instructions.slice(1, 3).map(ix => Buffer.from(ix.data)), guards.map(guard => guard.data));
    assert.deepEqual(Buffer.from(message.instructions.at(-1).data), openChannel.data);
    assert.deepEqual(message.instructions[1].accounts.map(({ address }) => address), guards[0].accounts.map(({ address }) => address));
    // Roles in a compiled message are the transaction's, so only the account no other instruction writes shows as read-only.
    assert.ok(message.instructions.slice(1, 3).every(ix => ix.accounts[2].role === AccountRole.READONLY));

    // Without guards the transaction is the one it always was.
    const plain = decompile(await prepareRingsFunding({
      rings: { client, mint }, walletKeypair, buyer, programAddress, amount, openChannel,
    }));
    assert.deepEqual(plain.instructions.map(ix => ix.programAddress), [SHIELDED_POOL_PROGRAM_ID, programAddress]);
  } finally {
    walletKeypair.destroy();
  }
});

test('a guard that is not a read-only require_label for the same provider stops Rings funding before any read', async () => {
  await initializePoseidon();
  const walletKeypair = ShieldedKeypair.generate();
  try {
    const buyer = walletKeypair.shieldedAddress().solanaAddress();
    const amount = 2_000_000n;
    const openChannel = await channelOpen(buyer, amount);
    let rpcReads = 0;
    const client = { async getAccount() { rpcReads++; return { ...registry, owner: buyer }; } };
    const params = { rings: { client, mint }, walletKeypair, buyer, programAddress: openChannel.programAddress, amount, openChannel };
    const good = labelGuard(openChannel, 1);
    const wrongDiscriminator = Buffer.from(good.data);
    wrongDiscriminator[0] ^= 1;
    const bad = [
      labelGuard(openChannel, 1, { programAddress: SPL_TOKEN_PROGRAM_ID }),
      labelGuard(openChannel, 1, { accounts: good.accounts.slice(0, 2) }),
      labelGuard(openChannel, 1, { accounts: good.accounts.map((account, index) => index === 2 ? { ...account, role: AccountRole.WRITABLE } : account) }),
      labelGuard(openChannel, 1, { accounts: good.accounts.map((account, index) => index === 1 ? { ...account, address: mint } : account) }),
      labelGuard(openChannel, 1, { accounts: good.accounts.map((account, index) => index === 0 ? { ...account, address: mint } : account) }),
      labelGuard(openChannel, 1, { data: Buffer.concat([good.data, Buffer.alloc(1)]) }),
      labelGuard(openChannel, 1, { data: wrongDiscriminator }),
      labelGuard(openChannel, 1, { data: good.data.subarray(0, 8) }),
    ];
    for (const guard of bad) {
      await assert.rejects(prepareRingsFunding({ ...params, guards: [good, guard] }), /Label guard must be a read-only require_label/);
    }
    // The checks on the channel open itself are unchanged by the presence of guards.
    await assert.rejects(prepareRingsFunding({ ...params, amount: 1_000_000n, guards: [good] }), /same buyer, USDC mint, ATA, and funding amount/);
    assert.equal(rpcReads, 0);
    // A valid guard passes every check and the funding then reaches its first read.
    await assert.rejects(prepareRingsFunding({ ...params, guards: [good] }), /USDC is not registered/);
    assert.equal(rpcReads, 1);
  } finally {
    walletKeypair.destroy();
  }
});

async function makeMockFundedClient(wallet, asset, amount) {
  const tree = await getTreeAddress(0);
  const leafIndex = 7n;
  const deposit = {
    owner: wallet.ownerHash(),
    blinding: depositBlinding(tree, leafIndex),
    asset,
    amount,
  };
  const outputSlot = {
    viewTag: wallet.confidentialViewTag(),
    payload: encodeOutputData(EncryptedScheme.proofless, encodeProofless(deposit)),
    outputContext: { tree, leafIndex, hash: ownerUtxoHash({ ...deposit, treeId: 0 }) },
  };
  const slot = 11n;
  const signature = '2'.repeat(64);
  const empty = { context: { slot }, data: [], paginationToken: null };
  let capturedAssemble = null;
  const client = {
    tree: '11111111111111111111111111111111',
    proofDataSource: 'prover',
    proofService: {
      prove() { assert.fail('unexpected prover request'); },
      proveMerge() { assert.fail('unexpected merge prover request'); },
    },
    async getAccount() { return registry; },
    async getLatestBlockhash() { return lifetime; },
    async getShieldedTransactionsByTags() { return empty; },
    async getShieldedTransactionsByNullifiers() { return empty; },
    async getEncryptedUtxosByTags() {
      return { ...empty, data: [{ slot, signature, outputs: [{ slot, txSignature: signature, outputSlot }] }] };
    },
    async assembleAuthorizedPrivateTransaction(req) {
      capturedAssemble = req;
      return compileUnsignedTransaction({
        feePayer: req.feePayer,
        lifetime,
        computeUnitLimit: 1_000_000,
        instructions: [{ programAddress: SHIELDED_POOL_PROGRAM_ID, accounts: [], data: Uint8Array.of(2) }],
      });
    },
    get lastAssemble() { return capturedAssemble; },
  };
  return client;
}

test('ephemeral Rings channel funding authorizes main wallet in proof while ephemeral buyer is feePayer and buyer', async () => {
  await initializePoseidon();
  const mainKeypair = ShieldedKeypair.generate();
  const ephemeralKeypair = ShieldedKeypair.generate();
  try {
    const mainWallet = mainKeypair.shieldedAddress();
    const ephemeralBuyer = ephemeralKeypair.shieldedAddress().solanaAddress();
    const amount = 2_000_000n;
    const openChannel = await channelOpen(ephemeralBuyer, amount);
    const client = await makeMockFundedClient(mainWallet, mint, 5_000_000n);

    // Rejects ephemeral=true when buyer equals main wallet.
    const selfOpen = await channelOpen(mainWallet.solanaAddress(), amount);
    await assert.rejects(
      prepareRingsFunding({
        rings: { client, mint }, walletKeypair: mainKeypair, buyer: mainWallet.solanaAddress(),
        programAddress: selfOpen.programAddress, amount, openChannel: selfOpen, ephemeral: true,
      }),
      /distinct from the Rings wallet/,
    );

    const tx = await prepareRingsFunding({
      rings: { client, mint }, walletKeypair: mainKeypair, buyer: ephemeralBuyer,
      programAddress: openChannel.programAddress, amount, openChannel, ephemeral: true,
    });
    const message = decompile(tx);
    assert.equal(message.feePayer.address, ephemeralBuyer);
    assert.notEqual(message.feePayer.address, mainWallet.solanaAddress());
    assert.deepEqual(message.instructions.map((ix) => ix.programAddress), [
      SHIELDED_POOL_PROGRAM_ID, openChannel.programAddress,
    ]);
  } finally {
    mainKeypair.destroy();
    ephemeralKeypair.destroy();
  }
});

test('gas withdrawal requires an independent relayer feePayer and authorizes main wallet in proof', async () => {
  await initializePoseidon();
  const mainKeypair = ShieldedKeypair.generate();
  const ephemeralKeypair = ShieldedKeypair.generate();
  const relayerKeypair = ShieldedKeypair.generate();
  try {
    const mainWallet = mainKeypair.shieldedAddress();
    const ephemeralBuyer = ephemeralKeypair.shieldedAddress().solanaAddress();
    const relayer = relayerKeypair.shieldedAddress().solanaAddress();
    const { SOL_MINT } = await import('@heliuslabs/spr');
    const client = await makeMockFundedClient(mainWallet, SOL_MINT, 50_000_000n);

    // Must reject omitted feePayer or feePayer === mainWallet (prevents 1-hop on-chain linking).
    await assert.rejects(
      prepareRingsGasWithdrawal({ rings: { client, mint }, walletKeypair: mainKeypair, recipient: ephemeralBuyer }),
      /requires a separate --gas-fee-payer relayer/,
    );
    await assert.rejects(
      prepareRingsGasWithdrawal({
        rings: { client, mint }, walletKeypair: mainKeypair, recipient: ephemeralBuyer,
        feePayer: mainWallet.solanaAddress(),
      }),
      /must differ from the main Rings wallet/,
    );

    const tx = await prepareRingsGasWithdrawal({
      rings: { client, mint }, walletKeypair: mainKeypair, recipient: ephemeralBuyer,
      lamports: 10_000_000n, feePayer: relayer,
    });
    const message = decompile(tx);
    assert.equal(message.feePayer.address, relayer);
    assert.notEqual(message.feePayer.address, mainWallet.solanaAddress());
    assert.equal(message.instructions[0].programAddress, SHIELDED_POOL_PROGRAM_ID);
  } finally {
    mainKeypair.destroy();
    ephemeralKeypair.destroy();
    relayerKeypair.destroy();
  }
});

test('reclaim-rings atomically places reclaim before the Rings deposit to the shielded recipient', async () => {
  await initializePoseidon();
  const mainKeypair = ShieldedKeypair.generate();
  const ephemeralKeypair = ShieldedKeypair.generate();
  try {
    const mainShielded = mainKeypair.shieldedAddress();
    const buyer = ephemeralKeypair.shieldedAddress().solanaAddress();
    const programAddress = address('BjoXGiBgYuVudGHFAzAcMoGxCUxCjj5i8UvzjdqRLj1q');
    const buyerTokens = await getAssociatedTokenAddress(buyer, mint, SPL_TOKEN_PROGRAM_ID);
    const reclaimData = createHash('sha256').update('global:reclaim').digest().subarray(0, 8);
    const reclaimInstruction = {
      programAddress,
      data: reclaimData,
      accounts: [
        { address: buyer, role: AccountRole.WRITABLE },
        { address: mint, role: AccountRole.READONLY },
        { address: buyer, role: AccountRole.WRITABLE },
        { address: buyer, role: AccountRole.WRITABLE },
        { address: buyerTokens, role: AccountRole.WRITABLE },
        { address: SPL_TOKEN_PROGRAM_ID, role: AccountRole.READONLY },
      ],
    };
    const client = {
      tree: '11111111111111111111111111111111',
      async getAccount() { return registry; },
      async getLatestBlockhash() { return lifetime; },
    };
    const tx = await prepareRingsReclaim({
      rings: { client, mint },
      buyer,
      recipient: Buffer.from(mainShielded.toBytes()).toString('hex'),
      programAddress,
      refundAmount: 750_000n,
      reclaimInstruction,
    });
    const message = decompile(tx);
    assert.equal(message.feePayer.address, buyer);
    assert.equal(message.config.computeUnitLimit, 1_000_000);
    assert.deepEqual(message.instructions.map((ix) => ix.programAddress), [
      programAddress, SHIELDED_POOL_PROGRAM_ID,
    ]);

    // Rejects arbitrary spliced setupInstructions.
    await assert.rejects(
      prepareRingsReclaim({
        rings: { client, mint }, buyer, recipient: mainShielded, programAddress,
        refundAmount: 750_000n, reclaimInstruction,
        setupInstructions: [{ programAddress: SPL_TOKEN_PROGRAM_ID, accounts: [], data: Buffer.from([1]) }],
      }),
      /idempotent ATA creation/,
    );

    // Rejects tampered discriminator before any RPC read.
    const badData = Buffer.from(reclaimData);
    badData[0] ^= 0xff;
    await assert.rejects(
      prepareRingsReclaim({
        rings: { client, mint }, buyer, recipient: mainShielded, programAddress,
        refundAmount: 750_000n, reclaimInstruction: { ...reclaimInstruction, data: badData },
      }),
      /Reclaim instruction must match/,
    );
  } finally {
    mainKeypair.destroy();
    ephemeralKeypair.destroy();
  }
});

test('settle-rings enforces Ed25519 adjacency immediately before settle and shields net payout', async () => {
  await initializePoseidon();
  const providerKeypair = ShieldedKeypair.generate();
  const treasuryKeypair = ShieldedKeypair.generate();
  try {
    const provider = providerKeypair.shieldedAddress().solanaAddress();
    const treasuryShielded = treasuryKeypair.shieldedAddress();
    const programAddress = address('BjoXGiBgYuVudGHFAzAcMoGxCUxCjj5i8UvzjdqRLj1q');
    const providerTokens = await getAssociatedTokenAddress(provider, mint, SPL_TOKEN_PROGRAM_ID);
    const cumulative = 1_000_000n;
    const { provider: netProviderAmount, fee } = settlementNetProviderAmount(0n, cumulative, 250);
    assert.equal(fee, 25_000n);
    assert.equal(netProviderAmount, 975_000n);

    const settleData = Buffer.alloc(16);
    createHash('sha256').update('global:settle').digest().copy(settleData, 0, 0, 8);
    settleData.writeBigUInt64LE(cumulative, 8);
    const settleInstruction = {
      programAddress,
      data: settleData,
      accounts: [
        { address: provider, role: AccountRole.WRITABLE },
        { address: mint, role: AccountRole.READONLY },
        { address: provider, role: AccountRole.WRITABLE },
        { address: providerTokens, role: AccountRole.WRITABLE },
        { address: provider, role: AccountRole.WRITABLE },
        { address: provider, role: AccountRole.READONLY },
        { address: SPL_TOKEN_PROGRAM_ID, role: AccountRole.READONLY },
        { address: provider, role: AccountRole.WRITABLE },
        { address: provider, role: AccountRole.READONLY },
        { address: provider, role: AccountRole.READONLY },
      ],
    };
    const voucherInstruction = {
      programAddress: ED25519_PROGRAM,
      accounts: [],
      data: Buffer.alloc(236),
    };
    const client = {
      tree: '11111111111111111111111111111111',
      async getAccount() { return registry; },
      async getLatestBlockhash() { return lifetime; },
    };

    const tx = await prepareRingsSettle({
      rings: { client, mint }, provider, recipient: treasuryShielded, programAddress,
      cumulative, netProviderAmount, voucherInstruction, settleInstruction,
    });
    const message = decompile(tx);
    assert.equal(message.config.computeUnitLimit, 1_000_000);
    assert.deepEqual(message.instructions.map((ix) => ix.programAddress), [
      ED25519_PROGRAM, programAddress, SHIELDED_POOL_PROGRAM_ID,
    ]);

    // Rejects netProviderAmount > cumulative (prevents draining provider's public ATA).
    await assert.rejects(
      prepareRingsSettle({
        rings: { client, mint }, provider, recipient: treasuryShielded, programAddress,
        cumulative, netProviderAmount: cumulative + 1n, voucherInstruction, settleInstruction,
      }),
      /cannot exceed cumulative/,
    );

    // Rejects wrong voucher program or cumulative mismatch.
    await assert.rejects(
      prepareRingsSettle({
        rings: { client, mint }, provider, recipient: treasuryShielded, programAddress,
        cumulative, netProviderAmount,
        voucherInstruction: { ...voucherInstruction, programAddress: SPL_TOKEN_PROGRAM_ID },
        settleInstruction,
      }),
      /Ed25519 signature precompile/,
    );
    await assert.rejects(
      prepareRingsSettle({
        rings: { client, mint }, provider, recipient: treasuryShielded, programAddress,
        cumulative: cumulative + 1n, netProviderAmount, voucherInstruction, settleInstruction,
      }),
      /Settle instruction must match/,
    );
  } finally {
    providerKeypair.destroy();
    treasuryKeypair.destroy();
  }
});

test('withdraw-fees-rings sweeps protocol fee vault directly into treasury Ring', async () => {
  await initializePoseidon();
  const treasuryKeypair = ShieldedKeypair.generate();
  try {
    const treasury = treasuryKeypair.shieldedAddress().solanaAddress();
    const programAddress = address('BjoXGiBgYuVudGHFAzAcMoGxCUxCjj5i8UvzjdqRLj1q');
    const treasuryTokens = await getAssociatedTokenAddress(treasury, mint, SPL_TOKEN_PROGRAM_ID);
    const withdrawFeesInstruction = {
      programAddress,
      data: createHash('sha256').update('global:withdraw_fees').digest().subarray(0, 8),
      accounts: [
        { address: treasury, role: AccountRole.READONLY },
        { address: mint, role: AccountRole.READONLY },
        { address: treasury, role: AccountRole.WRITABLE },
        { address: treasuryTokens, role: AccountRole.WRITABLE },
        { address: SPL_TOKEN_PROGRAM_ID, role: AccountRole.READONLY },
      ],
    };
    const client = {
      tree: '11111111111111111111111111111111',
      async getAccount() { return registry; },
      async getLatestBlockhash() { return lifetime; },
    };
    const tx = await prepareRingsWithdrawFees({
      rings: { client, mint }, treasury, recipient: treasuryKeypair.shieldedAddress(),
      programAddress, amount: 250_000n, withdrawFeesInstruction,
    });
    const message = decompile(tx);
    assert.deepEqual(message.instructions.map((ix) => ix.programAddress), [
      programAddress, SHIELDED_POOL_PROGRAM_ID,
    ]);
  } finally {
    treasuryKeypair.destroy();
  }
});

test('private transfer and N-way multi-transfer enforce bounds and approve exact recipients', async () => {
  await initializePoseidon();
  const sender = ShieldedKeypair.generate();
  const r1 = ShieldedKeypair.generate();
  const r2 = ShieldedKeypair.generate();
  try {
    const senderWallet = sender.shieldedAddress();
    const client = await makeMockFundedClient(senderWallet, mint, 5_000_000n);

    const singleTx = await prepareRingsTransfer({
      rings: { client, mint }, walletKeypair: sender,
      recipient: Buffer.from(r1.shieldedAddress().toBytes()).toString('hex'),
      amount: 1_000_000n,
    });
    assert.equal(decompile(singleTx).instructions[0].programAddress, SHIELDED_POOL_PROGRAM_ID);

    const multiTx = await prepareRingsMultiTransfer({
      rings: { client, mint }, walletKeypair: sender,
      payments: [
        { recipient: r1.shieldedAddress(), amount: 1_500_000n },
        { recipient: Buffer.from(r2.shieldedAddress().toBytes()).toString('hex'), amount: 500_000n },
      ],
    });
    assert.equal(decompile(multiTx).instructions[0].programAddress, SHIELDED_POOL_PROGRAM_ID);

    await assert.rejects(
      prepareRingsMultiTransfer({ rings: { client, mint }, walletKeypair: sender, payments: [] }),
      /between 1 and 15/,
    );
    await assert.rejects(
      prepareRingsMultiTransfer({
        rings: { client, mint }, walletKeypair: sender,
        payments: Array.from({ length: 16 }, () => ({ recipient: r1.shieldedAddress(), amount: 1n })),
      }),
      /between 1 and 15/,
    );
  } finally {
    sender.destroy();
    r1.destroy();
    r2.destroy();
  }
});

test('read-only Rings audit bundle syncs balances and transactions without holding any spend key', async () => {
  await initializePoseidon();
  const kp = ShieldedKeypair.generate();
  try {
    const bundle = exportRingsAuditBundle(kp);
    assert.equal(bundle.version, 1);
    assert.equal(bundle.readOnly, true);
    assert.equal(bundle.shieldedAddressHex.length, kp.shieldedAddress().toBytes().length * 2);
    assert.equal(bundle.viewingKeyHex.length, 64);
    assert.equal(bundle.nullifierKeyHex.length, 62);
    assert.equal('signingKeyHex' in bundle, false);
    assert.equal('secretKey' in bundle, false);

    // Parses hex shielded recipient cleanly.
    const parsedRecipient = parseShieldedRecipient(bundle.shieldedAddressHex);
    assert.equal(parsedRecipient.solanaAddress(), bundle.solanaAddress);

    const imported = await importRingsAuditBundle(bundle);
    imported.destroy();

    // Rejects bundles with spending key fields or readOnly !== true.
    await assert.rejects(
      importRingsAuditBundle({ ...bundle, signingKeyHex: '00'.repeat(32) }),
      /must not contain spending key/,
    );
    await assert.rejects(
      importRingsAuditBundle({ ...bundle, readOnly: false }),
      /readOnly JSON/,
    );

    const client = await makeMockFundedClient(kp.shieldedAddress(), mint, 4_200_000n);
    const report = await inspectRingsAudit({ rings: { client, mint }, bundle });
    assert.equal(report.readOnly, true);
    assert.equal(report.solanaAddress, bundle.solanaAddress);
    assert.equal(report.balances.length, 1);
    assert.equal(report.balances[0].asset, mint);
    assert.equal(report.balances[0].amount, '4200000');
    assert.equal(report.transactions.length, 1);
    assert.equal(report.transactions[0].amount, '4200000');
  } finally {
    kp.destroy();
  }
});
