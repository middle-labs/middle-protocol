// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { AnchorProvider, Program } from '@anchor-lang/core';
import { AccountRole, address, createNoopSigner, generateKeyPairSigner } from '@solana/kit';
import {
  checkLabelWindow,
  defineLabelInstruction,
  parseLabelName,
  setCuratorInstruction,
  setLabelInstruction,
  setProviderInfoInstruction,
  unixNow,
} from './marketplace.mjs';
import {
  PERMISSIONS_ALL,
  SQUADS_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  compileVaultTransactionMessage,
  decodeSquadsMultisig,
  decodeSquadsProgramConfig,
  executeViaSquadsMultisig,
  multisigCreateV2Instruction,
  proposalApproveInstruction,
  proposalCreateInstruction,
  squadsMultisigPda,
  squadsProgramConfigPda,
  squadsProposalPda,
  squadsTransactionPda,
  squadsVaultPda,
  vaultTransactionCreateInstruction,
  vaultTransactionExecuteInstruction,
  withRateLimitRetry,
} from './squads.mjs';

const IDL_URL = new URL('../target/idl/inference_marketplace.json', import.meta.url);
const MARKETPLACE_PROGRAM_ID = address('6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP');

function testProgram(t) {
  let idl;
  try {
    idl = JSON.parse(readFileSync(IDL_URL, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    t.skip('Build the Anchor IDL first');
    return null;
  }
  const provider = new AnchorProvider(
    { url: 'http://127.0.0.1:8899', websocketUrl: 'ws://127.0.0.1:8900' },
    createNoopSigner(SYSTEM_PROGRAM_ID),
  );
  return new Program(idl, provider);
}

// Verified live devnet Squads v4 admin multisig fixtures
const DEVNET_ADMIN = {
  createKey: address('BsF6dzzgXoKqMjTtYmuU4uG6GeTVWiVNFeqE1VLojJiM'),
  creator: address('42baKLEZqayVvN2v2vWSkbfXr5Vj8gvrw7WW1DYnGTG4'),
  programConfig: address('BSTq9w3kZwNwpBXJEvTZz2G9ZTNyKBvoSeXMvwb4cNZr'),
  treasury: address('HM5y4mz3Bt9JY9mr1hkyhnvqxSH4H2u2451j7Hc2dtvK'),
  multisigPda: address('DX4M1GnQGVfhq5fsbzRsYSzwTdR9KzGUZhCtYFggz5V5'),
  vaultPda: address('5rRWpr4dSi8JW6nZvLsypEhhy9y2vKdXcQPAvfJKgFTZ'),
  transactionPda: address('KeHhaAXhJgze39Td6VxYSdrtbhqQHW33uJjhDicRwRW'),
  proposalPda: address('DMQBhr7P9TnWr2unqWu2G7K9EnjYy4V9TPQVymJsk3an'),
  signers: [
    address('86H4M6LbRfwNCHcbARAdwJtT2zH8m9RQnS6k8M8gLqGQ'),
    address('J4bgiQZ5sn2eCEhjV4KMwXQNgxHsUJvAhjFU6DvtB5tR'),
    address('4dxsqHVVyR6YrN65Vdnp99iUfQB5EGM1dPWCKj9DKa6Z'),
  ],
};

test('Squads v4 PDA helpers match live devnet admin accounts', async () => {
  assert.equal(await squadsProgramConfigPda(), DEVNET_ADMIN.programConfig);
  assert.equal(await squadsMultisigPda(DEVNET_ADMIN.createKey), DEVNET_ADMIN.multisigPda);
  assert.equal(await squadsVaultPda(DEVNET_ADMIN.multisigPda, 0), DEVNET_ADMIN.vaultPda);
  assert.equal(await squadsTransactionPda(DEVNET_ADMIN.multisigPda, 1n), DEVNET_ADMIN.transactionPda);
  assert.equal(await squadsProposalPda(DEVNET_ADMIN.multisigPda, 1n), DEVNET_ADMIN.proposalPda);
  assert.throws(() => squadsVaultPda(DEVNET_ADMIN.multisigPda, 256), RangeError);
});

test('Squads account decoders parse live devnet ProgramConfig and Multisig bytes', () => {
  const pcHex =
    'c4d25ae790958c3ff2e0390972db5f12d4c1cf5231cda639d7de09b4953fe1a2f8a287976c6c7ed00000000000000000f2e0390972db5f12d4c1cf5231cda639d7de09b4953fe1a2f8a287976c6c7ed00000000000000000';
  const pc = decodeSquadsProgramConfig(Buffer.from(pcHex, 'hex'));
  assert.equal(pc.creationFee, 0n);
  assert.equal(pc.treasury, DEVNET_ADMIN.treasury);

  const msHex =
    'e07479ba44a14feca173d9776d311f69e1f6464fa241f6f9eca164cf9bbddc57133358c64758b712' +
    '0000000000000000000000000000000000000000000000000000000000000000' +
    '0200000000000100000000000000000000000000000000fd03000000' +
    '360b264abab130e48d1da6262b355c35bbde8bafba0d4c64b51397a16b5a8bf607' +
    '695bde7874756c00c4ebe518fb52cac5b20c744d2808f3947446f497bf1c6f8507' +
    'fd82a368aabdb90b1dd12e91d29313297079af15acbdb345a6c3dfc685bdf89607';
  const ms = decodeSquadsMultisig(Buffer.from(msHex, 'hex'));
  assert.equal(ms.createKey, DEVNET_ADMIN.createKey);
  assert.equal(ms.configAuthority, SYSTEM_PROGRAM_ID);
  assert.equal(ms.threshold, 2);
  assert.equal(ms.timeLock, 0);
  assert.equal(ms.transactionIndex, 1n);
  assert.equal(ms.staleTransactionIndex, 0n);
  assert.equal(ms.rentCollector, null);
  assert.equal(ms.bump, 253);
  assert.equal(ms.members.length, 3);
  assert.equal(ms.members[0].key, DEVNET_ADMIN.signers[2]);
  assert.equal(ms.members[1].key, DEVNET_ADMIN.signers[0]);
  assert.equal(ms.members[2].key, DEVNET_ADMIN.signers[1]);
  assert.equal(ms.members[0].permissions, PERMISSIONS_ALL);

  assert.throws(() => decodeSquadsProgramConfig(Buffer.alloc(10)));
  assert.throws(() => decodeSquadsMultisig(Buffer.alloc(10)));
});

test('all 5 Squads v4 instruction builders match live devnet admin transaction bytes', () => {
  // 1. multisig_create_v2 (devnet tx 5Yd6i...)
  const createIx = multisigCreateV2Instruction({
    programConfig: DEVNET_ADMIN.programConfig,
    treasury: DEVNET_ADMIN.treasury,
    multisig: DEVNET_ADMIN.multisigPda,
    createKey: DEVNET_ADMIN.createKey,
    creator: DEVNET_ADMIN.creator,
    threshold: 2,
    members: DEVNET_ADMIN.signers,
    timeLock: 0,
  });
  assert.equal(createIx.programAddress, SQUADS_PROGRAM_ID);
  assert.equal(
    Buffer.from(createIx.data).toString('hex'),
    '32ddc75d28f58be900020003000000695bde7874756c00c4ebe518fb52cac5b20c744d2808f3947446f497bf1c6f8507fd82a368aabdb90b1dd12e91d29313297079af15acbdb345a6c3dfc685bdf89607360b264abab130e48d1da6262b355c35bbde8bafba0d4c64b51397a16b5a8bf607000000000000',
  );
  assert.deepEqual(
    createIx.accounts.map((a) => [a.address, a.role]),
    [
      [DEVNET_ADMIN.programConfig, AccountRole.READONLY],
      [DEVNET_ADMIN.treasury, AccountRole.WRITABLE],
      [DEVNET_ADMIN.multisigPda, AccountRole.WRITABLE],
      [DEVNET_ADMIN.createKey, AccountRole.READONLY_SIGNER],
      [DEVNET_ADMIN.creator, AccountRole.WRITABLE_SIGNER],
      [SYSTEM_PROGRAM_ID, AccountRole.READONLY],
    ],
  );

  // 2. vault_transaction_create (devnet tx 3ex6g...)
  const innerMessageHex =
    '010101044817ecf8babf602098720be6470119a4ec82c0673f33d8244bd1710abbb147d455c845d9d31f417520b7f994fa40957900957b6d875c549b4c2b1de180ecbfcb4f6931630da149e0117130c0a24e27590590ce2e1ec80f4b9a8e461c9a8328ba06a7d517187bd16635dad40455fdc2c0c124c68f215675a5dbbacb5f08000000010203010003200087cf2e1f985e7bf70065cd1d0000000000f2052a01000000100e00000000000000';
  const vtxCreateIx = vaultTransactionCreateInstruction({
    multisig: DEVNET_ADMIN.multisigPda,
    transaction: DEVNET_ADMIN.transactionPda,
    creator: DEVNET_ADMIN.signers[0],
    rentPayer: DEVNET_ADMIN.signers[0],
    vaultIndex: 0,
    ephemeralSigners: 0,
    transactionMessage: Buffer.from(innerMessageHex, 'hex'),
  });
  assert.equal(
    Buffer.from(vtxCreateIx.data).toString('hex'),
    '30fa4ea8d0e2dad30000ad000000' + innerMessageHex + '00',
  );

  // 3. proposal_create (devnet tx bw7xM...)
  const propCreateIx = proposalCreateInstruction({
    multisig: DEVNET_ADMIN.multisigPda,
    proposal: DEVNET_ADMIN.proposalPda,
    creator: DEVNET_ADMIN.signers[0],
    rentPayer: DEVNET_ADMIN.signers[0],
    transactionIndex: 1n,
    draft: false,
  });
  assert.equal(Buffer.from(propCreateIx.data).toString('hex'), 'dc3c49e01e6c4f9f010000000000000000');

  // 4. proposal_approve (devnet tx 3RLX4...)
  const propApproveIx = proposalApproveInstruction({
    multisig: DEVNET_ADMIN.multisigPda,
    member: DEVNET_ADMIN.signers[0],
    proposal: DEVNET_ADMIN.proposalPda,
  });
  assert.equal(Buffer.from(propApproveIx.data).toString('hex'), '9025a488bcd82af800');

  // 5. vault_transaction_execute (devnet tx 25Zio...)
  const remaining = [
    { address: DEVNET_ADMIN.vaultPda, role: AccountRole.WRITABLE },
    { address: address('6mrn3cNugUCeRsLVbGroV3PHYNX55ZmzGPGPetbfCpaW'), role: AccountRole.WRITABLE },
    { address: MARKETPLACE_PROGRAM_ID, role: AccountRole.READONLY },
    { address: address('Sysvar1nstructions1111111111111111111111111'), role: AccountRole.READONLY },
  ];
  const execIx = vaultTransactionExecuteInstruction({
    multisig: DEVNET_ADMIN.multisigPda,
    proposal: DEVNET_ADMIN.proposalPda,
    transaction: DEVNET_ADMIN.transactionPda,
    member: DEVNET_ADMIN.signers[0],
    remainingAccounts: remaining,
  });
  assert.equal(Buffer.from(execIx.data).toString('hex'), 'c208a15799a419ab');
  assert.equal(execIx.accounts.length, 8);
  assert.equal(execIx.accounts[4].address, DEVNET_ADMIN.vaultPda);
  assert.equal(execIx.accounts[4].role, AccountRole.WRITABLE);
});

test('compileVaultTransactionMessage orders accounts and downgrades vaultPda while keeping external payer as signer', async (t) => {
  const program = testProgram(t);
  if (!program) return;
  const vault = DEVNET_ADMIN.vaultPda;
  const externalPayer = DEVNET_ADMIN.signers[0];
  const curatorSigner = await generateKeyPairSigner();
  const providerSigner = await generateKeyPairSigner();

  // Case A: payer === vaultPda (defineLabel)
  const defineVaultPayer = await defineLabelInstruction(program, {
    admin: vault,
    payer: vault,
    name: 'zdrcanary',
    meaning: 'zdr-canary: Container ZDR canary verified',
  });
  const compiledVaultPayer = compileVaultTransactionMessage([defineVaultPayer], vault);
  assert.equal(compiledVaultPayer.numSigners, 1);
  assert.equal(compiledVaultPayer.numWritableSigners, 1);
  assert.equal(compiledVaultPayer.accountKeys[0], vault);
  const vaultRemA = compiledVaultPayer.remainingAccounts.find((a) => a.address === vault);
  assert.equal(vaultRemA.role, AccountRole.WRITABLE); // downgraded from WRITABLE_SIGNER!

  // Case B: payer !== vaultPda (externalPayer) across defineLabel, setCurator, setLabel, setProviderInfo
  const defineExtPayer = await defineLabelInstruction(program, {
    admin: vault,
    payer: externalPayer,
    name: 'zdepolicy',
    meaning: 'zde-policy: Zero Data Egress policy attested',
  });
  const compiledExtPayer = compileVaultTransactionMessage([defineExtPayer], vault);
  assert.equal(compiledExtPayer.numSigners, 2);
  assert.equal(compiledExtPayer.numWritableSigners, 1);
  assert.equal(compiledExtPayer.accountKeys[0], externalPayer);
  assert.equal(compiledExtPayer.accountKeys[1], vault);
  assert.equal(compiledExtPayer.remainingAccounts[0].address, externalPayer);
  assert.equal(compiledExtPayer.remainingAccounts[0].role, AccountRole.WRITABLE_SIGNER);
  assert.equal(compiledExtPayer.remainingAccounts[1].address, vault);
  assert.equal(compiledExtPayer.remainingAccounts[1].role, AccountRole.READONLY);

  // setCurator + setLabel + setProviderInfo compilation
  const setCuratorIx = await setCuratorInstruction(program, {
    authority: vault,
    curator: curatorSigner.address,
    voidGrants: false,
  });
  const now = unixNow();
  const expiresAt = now + 365n * 86400n;
  checkLabelWindow(expiresAt, now);
  const setLabelIx = await setLabelInstruction(program, {
    curator: curatorSigner.address,
    payer: externalPayer,
    provider: providerSigner.address,
    label: 0,
    expiresAt,
    evidenceHash: Buffer.alloc(32, 0xaa),
  });
  const setInfoIx = await setProviderInfoInstruction(program, {
    curator: curatorSigner.address,
    payer: externalPayer,
    provider: providerSigner.address,
    operator: 'Untethered Router (Devnet)',
    jurisdiction: 'CA',
    website: 'https://untethered-router-dashboard.fly.dev',
    note: 'ZDE reference provider on Fly.io',
  });

  const cCurator = compileVaultTransactionMessage([setCuratorIx], vault);
  assert.equal(cCurator.remainingAccounts.find((a) => a.address === vault).role, AccountRole.READONLY);

  const cLabel = compileVaultTransactionMessage([setLabelIx, setInfoIx], curatorSigner.address);
  assert.equal(cLabel.numSigners, 2);
  assert.equal(cLabel.numWritableSigners, 1);
  assert.equal(cLabel.remainingAccounts.find((a) => a.address === externalPayer).role, AccountRole.WRITABLE_SIGNER);
  assert.equal(cLabel.remainingAccounts.find((a) => a.address === curatorSigner.address).role, AccountRole.READONLY);
});

test('initial 4 devnet label definitions satisfy on-chain grammar and meaning limits', () => {
  const initialLabels = [
    ['zdrcanary', 'zdr-canary: Container ZDR canary verified'],
    ['zdepolicy', 'zde-policy: Zero Data Egress policy attested'],
    ['teenitro', 'tee-nitro: AWS Nitro Enclave attestation verified'],
    ['teesnp', 'tee-snp: AMD SEV-SNP hardware attestation verified'],
  ];
  for (const [name, meaning] of initialLabels) {
    assert.equal(parseLabelName(name), name);
    const bytes = Buffer.from(meaning, 'utf8');
    assert.ok(bytes.length >= 1 && bytes.length <= 64);
    assert.ok(bytes.every((b) => b >= 0x20 && b <= 0x7e));
  }
});

test('compileVaultTransactionMessage throws RangeError when instructions or account indexes exceed 255', () => {
  const vault = DEVNET_ADMIN.vaultPda;
  const singleIx = {
    programAddress: MARKETPLACE_PROGRAM_ID,
    accounts: [{ address: vault, role: AccountRole.WRITABLE_SIGNER }],
    data: Buffer.from([1]),
  };
  const tooManyIxs = Array.from({ length: 256 }, () => singleIx);
  assert.throws(() => compileVaultTransactionMessage(tooManyIxs, vault), RangeError);

  const manyAccountRefsIx = {
    programAddress: MARKETPLACE_PROGRAM_ID,
    accounts: Array.from({ length: 256 }, (_, idx) => ({
      address: idx === 0 ? vault : DEVNET_ADMIN.signers[idx % DEVNET_ADMIN.signers.length],
      role: idx === 0 ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY,
    })),
    data: Buffer.from([1]),
  };
  assert.throws(() => compileVaultTransactionMessage([manyAccountRefsIx], vault), RangeError);
});

test('executeViaSquadsMultisig exportTx advances transactionIndex, transactionPda, and proposalPda with transactionIndexOffset', async (t) => {
  const program = testProgram(t);
  if (!program) return;
  const msHex =
    'e07479ba44a14feca173d9776d311f69e1f6464fa241f6f9eca164cf9bbddc57133358c64758b712' +
    '0000000000000000000000000000000000000000000000000000000000000000' +
    '0200000000000100000000000000000000000000000000fd03000000' +
    '360b264abab130e48d1da6262b355c35bbde8bafba0d4c64b51397a16b5a8bf607' +
    '695bde7874756c00c4ebe518fb52cac5b20c744d2808f3947446f497bf1c6f8507' +
    'fd82a368aabdb90b1dd12e91d29313297079af15acbdb345a6c3dfc685bdf89607';
  const msBase64 = Buffer.from(msHex, 'hex').toString('base64');
  const mockRpc = {
    getAccountInfo: () => ({
      send: async () => ({ value: { data: [msBase64, 'base64'] } }),
    }),
  };

  const ix = await defineLabelInstruction(program, {
    admin: DEVNET_ADMIN.vaultPda,
    payer: DEVNET_ADMIN.signers[0],
    name: 'zdrcanary',
    meaning: 'zdr-canary: Container ZDR canary verified',
  });

  const exports = [];
  for (let offset = 0n; offset < 3n; offset++) {
    exports.push(await executeViaSquadsMultisig({
      rpc: mockRpc,
      multisigPda: DEVNET_ADMIN.multisigPda,
      vaultPda: DEVNET_ADMIN.vaultPda,
      instructions: [ix],
      exportTx: true,
      transactionIndexOffset: offset,
      summary: { offset: offset.toString() },
    }));
  }

  assert.deepEqual(exports.map((e) => e.transactionIndex), ['2', '3', '4']);
  assert.equal(new Set(exports.map((e) => e.transactionPda)).size, 3);
  assert.equal(new Set(exports.map((e) => e.proposalPda)).size, 3);
  for (let i = 0; i < 3; i++) {
    const idx = BigInt(i + 2);
    assert.equal(exports[i].transactionPda, await squadsTransactionPda(DEVNET_ADMIN.multisigPda, idx));
    assert.equal(exports[i].proposalPda, await squadsProposalPda(DEVNET_ADMIN.multisigPda, idx));
    const propData = Buffer.from(exports[i].squadsSteps.proposalCreate.dataBase64, 'base64');
    assert.equal(propData.readBigUInt64LE(8), idx);
  }

  await assert.rejects(
    () => executeViaSquadsMultisig({
      rpc: mockRpc,
      multisigPda: DEVNET_ADMIN.multisigPda,
      vaultPda: DEVNET_ADMIN.vaultPda,
      instructions: [ix],
      exportTx: true,
      transactionIndexOffset: -1n,
    }),
    RangeError,
  );
});

test('withRateLimitRetry retries transient HTTP 429 failures and fails fast on non-429 errors', async () => {
  let calls = 0;
  const result = await withRateLimitRetry(async () => {
    calls++;
    if (calls < 3) {
      const err = new Error('HTTP error (429): Too Many Requests');
      err.context = { statusCode: 429 };
      throw err;
    }
    return 'ok';
  }, 4, 1);
  assert.equal(result, 'ok');
  assert.equal(calls, 3);

  let nonRetryCalls = 0;
  await assert.rejects(
    () => withRateLimitRetry(async () => {
      nonRetryCalls++;
      throw new Error('Account not found');
    }, 4, 1),
    /Account not found/,
  );
  assert.equal(nonRetryCalls, 1);

  let exhaustedCalls = 0;
  await assert.rejects(
    () => withRateLimitRetry(async () => {
      exhaustedCalls++;
      throw new Error('Too Many Requests');
    }, 3, 1),
    /Too Many Requests/,
  );
  assert.equal(exhaustedCalls, 3);
});
