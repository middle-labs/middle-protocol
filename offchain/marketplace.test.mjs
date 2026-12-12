import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { AccountRole, generateKeyPairSigner, getAddressEncoder, getBase58Decoder } from '@solana/kit';
import { AnchorProvider, Program } from '@anchor-lang/core';
import { openVoucherStore, authorize } from './authorizer.mjs';
import {
  INSTRUCTIONS, SYSTEM, TOKEN, TOKEN_2022, UPGRADE_LOADER, acceptAdminInstruction, allowedMintPda,
  applyTreasuryInstruction, auditGovernanceState, checkChannel, checkLabelWindow, checkLabels,
  clearLabelInstruction, closeChannelInstruction, configPda, countedView, decodeLabelHistory,
  decodeProgramData, defineLabelInstruction, exportInstructionsForMultisig, feeVaultPda, fetchStats,
  fetchTrust, fetchVocabulary, governancePda, hashFile, isRestManifest, isoTime, labelPda,
  listProviders, loadManifest, parseExpiryDate, parseLabelPolicy, policyVerdict, pda, printable,
  proposeAdminInstruction, proposeTreasuryInstruction, providerPayoutPda, providerPda, readStats,
  readTrust, readVoucher, registerMintInstruction, registerProviderInstruction,
  requireLabelInstruction, resolveLabels, sameHash, setChainGenesisInstruction,
  setCircuitBreakerInstruction, setCuratorInstruction, setFeeInstruction, setGuardianInstruction,
  setLabelInstruction, setMintEnabledInstruction, setPausedInstruction, setProviderBannedInstruction,
  setProviderInfoInstruction, setProviderPayoutInstruction, setVerifierInstruction, settleInstruction,
  signVoucher, statedView, statsPda, tokenAccount, topUpChannelInstruction, trustPda, units, vaultPda,
  verifyVoucher, voucherInstruction, voucherMessage, withdrawFeesInstruction,
} from './marketplace.mjs';

async function fixture() {
  const [buyer, program, provider, channel] = await Promise.all(Array.from({ length: 4 }, () => generateKeyPairSigner()));
  const manifest = {
    provider: provider.address,
    host: 'example.com',
    port: 8443,
    model: 'sentiment-v1',
    pcr0: '11'.repeat(48),
    pcr3: '22'.repeat(48),
    priceUnits: '150000',
    hash: Buffer.alloc(32, 123),
  };
  const config = { verifierEpoch: 1n, paused: false };
  const expiresAt = BigInt(Math.floor(Date.now() / 1000)) + 300n;
  const record = { verifierEpoch: 1n, provider: provider.address, banned: false, manifestHash: manifest.hash, expiresAt };
  const state = {
    buyer: buyer.address, provider: provider.address, settled: 0n, deposit: 600000n,
    channelId: Buffer.alloc(32, 99), manifestHash: manifest.hash, expiresAt,
  };
  return { buyer, program: program.address, channel: channel.address, manifest, config, record, state };
}

test('vouchers bind the cluster genesis, buyer, program, channel, incarnation and USDC amount', async () => {
  const { buyer, program, channel, state } = await fixture();
  const devnetGenesis = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
  const mainnetGenesis = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
  const voucher = await signVoucher(buyer, devnetGenesis, program, channel, state, 150000n);
  const { cumulative, signature } = readVoucher(voucher);
  assert.ok(await verifyVoucher(devnetGenesis, program, channel, state, cumulative, signature));
  assert.equal(await verifyVoucher(mainnetGenesis, program, channel, state, cumulative, signature), false);
  assert.throws(() => voucherMessage(SYSTEM, program, channel, state.channelId, cumulative));
  assert.equal(await verifyVoucher(devnetGenesis, SYSTEM, channel, state, cumulative, signature), false);
  assert.equal(await verifyVoucher(devnetGenesis, program, SYSTEM, state, cumulative, signature), false);
  assert.equal(await verifyVoucher(devnetGenesis, program, channel, state, cumulative + 1n, signature), false);
  assert.equal(await verifyVoucher(devnetGenesis, program, channel, { ...state, channelId: Buffer.alloc(32, 2) }, cumulative, signature), false);
  await assert.rejects(signVoucher(buyer, devnetGenesis, program, channel, state, state.deposit + 1n));
  assert.throws(() => readVoucher({ ...voucher, signature: voucher.signature + ' ' }));
  const { data } = voucherInstruction(devnetGenesis, program, channel, state, cumulative, signature);
  assert.equal(data.length, 268);
  assert.deepEqual([...data.subarray(0, 16)], [1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 156, 0, 255, 255]);
  assert.equal(data.readBigUInt64LE(260), cumulative);
});

test('provider manifest hashes are deterministic and bind exact price and policy', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'untethered-manifest-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const { manifest: { hash, ...terms } } = await fixture();
  const path = join(folder, 'manifest.json');
  await writeFile(path, JSON.stringify(terms));
  const first = await loadManifest(path);
  await writeFile(path, JSON.stringify({ ...terms, host: 'EXAMPLE.COM' }, null, 2));
  assert.deepEqual((await loadManifest(path)).hash, first.hash);
  await writeFile(path, JSON.stringify({ ...terms, priceUnits: '150001' }));
  assert.notDeepEqual((await loadManifest(path)).hash, first.hash);
  await writeFile(path, JSON.stringify({ ...terms, priceUnits: '1.5' }));
  await assert.rejects(loadManifest(path));
  assert.throws(() => units('18446744073709551616'));
});

test('paid admission rejects bans, verifier rotations, policy changes and imminent expiry', async () => {
  const { config, record, state, manifest } = await fixture();
  const now = state.expiresAt - 100n;
  checkChannel(config, record, state, manifest, now);
  assert.throws(() => checkChannel({ ...config, verifierEpoch: 0n }, { ...record, verifierEpoch: 0n }, state, manifest, now));
  assert.throws(() => checkChannel({ ...config, paused: true }, record, state, manifest, now));
  assert.throws(() => checkChannel(config, { ...record, banned: true }, state, manifest, now));
  assert.throws(() => checkChannel({ ...config, verifierEpoch: 2n }, record, state, manifest, now));
  assert.throws(() => checkChannel(config, record, { ...state, manifestHash: Buffer.alloc(32) }, manifest, now));
  assert.throws(() => checkChannel(config, record, state, manifest, state.expiresAt - 59n));
});

test('authorization atomically accepts one voucher per paid call across restart', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'untethered-voucher-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const filename = join(folder, 'payments.sqlite');
  const { buyer, program, channel, config, record, state, manifest } = await fixture();
  const network = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
  const devnetGenesisBytes = Buffer.from('ce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab', 'hex');
  const signed = async (cumulative) => ({
    network, program, channel, provider: manifest.provider,
    voucher: await signVoucher(buyer, network, program, channel, state, cumulative),
  });
  const ledger = {
    config,
    governanceQueue: { chainGenesis: devnetGenesisBytes },
    provider: record,
    channel: state,
  };
  const anchor = {
    address: program,
    provider: { rpc: { getMultipleAccounts: () => ({ send: async () => ({
      value: Array(4).fill({ owner: program, executable: false, data: ['', 'base64'] }),
    }) }) } },
    coder: { accounts: { decode: (name) => ledger[name] } },
  };
  let store = openVoucherStore(filename);
  try {
    const accept = (value) => authorize(anchor, network, manifest, store, value);
    const first = await signed(150000n);
    assert.equal(await accept({ ...first, prompt: 'discard' }), false);
    assert.equal(await accept({ ...first, network: 'another-network' }), false);
    assert.equal(await accept(await signed(300000n)), false);
    assert.deepEqual((await Promise.all([accept(first), accept(first)])).sort(), [false, true]);
    store.close();
    store = openVoucherStore(filename);
    assert.equal(await accept(first), false);
    const second = await signed(300000n);
    assert.equal(await accept(second), true);
    assert.deepEqual(store.latest(network, program, channel), second.voucher);
    assert.equal(store.latest('another-network', program, channel), null);
  } finally {
    store.close();
  }
});

test('loadManifest reads version 3 and rejects version 2', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'untethered-rest-manifest-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const { manifest: { hash, ...legacy } } = await fixture();
  const { provider } = legacy;
  const rest = {
    version: 3,
    provider,
    endpoint: 'https://example.com',
    model: 'sentiment-v1',
    prices: { input: '1000000', output: '2000000', cacheRead: '0', cacheWrite: '0' },
    minimumCharge: '2000',
    privacy: { tier: 'zde', policyHash: '12'.repeat(32) },
  };
  const path = join(folder, 'manifest.json');
  const load = async (value) => {
    await writeFile(path, JSON.stringify(value));
    return loadManifest(path);
  };

  const loaded = await load(rest);
  assert.equal(isRestManifest(loaded), true);
  assert.equal(loaded.minimumCharge, '2000');
  assert.equal(loaded.hash.length, 32);
  assert.ok(loaded.admissionHash);
  assert.notDeepEqual((await load({ ...rest, minimumCharge: '2001' })).hash, loaded.hash);
  assert.equal(isRestManifest(await load(legacy)), false);

  const { minimumCharge, ...retired } = { ...rest, version: 2 };
  await assert.rejects(load(retired), /Manifest version 2 is retired/);
  await assert.rejects(load({ ...rest, minimumCharge: '0' }), /minimumCharge must be at least 1/);
});

test('two increments overwrite one row and a crash between them leaves the first redeemable', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'untethered-increments-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const filename = join(folder, 'payments.sqlite');
  const { program, channel } = await fixture();
  const network = 'local-genesis';
  const baseline = 1000n;
  const upfront = 200n;
  const remainder = 300n;
  const voucher = (cumulative, fill) => ({
    cumulativeUnits: String(cumulative), signature: Buffer.alloc(64, fill).toString('base64'),
  });
  const first = voucher(baseline + upfront, 1);
  const second = voucher(baseline + upfront + remainder, 2);
  const store = openVoucherStore(filename);
  const restarted = openVoucherStore(filename);
  const inspect = new DatabaseSync(filename);
  try {
    // The remainder is not an exact increment from the channel's settled balance.
    assert.equal(store.accept(network, program, channel, second, baseline, upfront), false);
    assert.equal(store.accept(network, program, channel, first, baseline, upfront), true);
    assert.deepEqual(store.latest(network, program, channel), first);
    // A provider that crashes here restarts on the same file and still holds the first voucher.
    assert.deepEqual(restarted.latest(network, program, channel), first);
    assert.equal(restarted.accept(network, program, channel, first, baseline, upfront), false);
    assert.equal(store.accept(network, program, channel, second, baseline, remainder), true);
    assert.deepEqual(store.latest(network, program, channel), second);
    assert.deepEqual(restarted.latest(network, program, channel), second);
    assert.equal(inspect.prepare('SELECT count(*) AS rows FROM voucher').get().rows, 1);
  } finally {
    inspect.close();
    restarted.close();
    store.close();
  }
});

test('generated Anchor v2 accounts and instruction wire layout match the client', (t) => {
  let idl;
  try {
    idl = JSON.parse(readFileSync(new URL('../target/idl/inference_marketplace.json', import.meta.url)));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return t.skip('Build the Anchor IDL first');
  }
  // A local endpoint is sufficient for this test. No RPC call is made.
  const wallet = { address: SYSTEM };
  const provider = new AnchorProvider('http://127.0.0.1:8899', wallet);
  const program = new Program(idl, provider);
  assert.deepEqual(Object.keys(program.account).sort(), [
    'allowedMint', 'buyerSequence', 'channel', 'config', 'governanceQueue', 'labelDef', 'pqGuard',
    'provider', 'providerPayout', 'providerStats', 'providerTrust',
  ]);
  for (const name of [
    'setCurator', 'defineLabel', 'setLabel', 'clearLabel', 'setProviderInfo', 'requireLabel',
    'proposeTreasury', 'applyTreasury', 'setCircuitBreaker',
    'initPqGuard', 'initPqProof', 'appendPqProofChunk', 'verifyPqAction', 'rotatePqRoot',
    'registerMint', 'setMintEnabled', 'setProviderPayout', 'topUpChannel', 'closeChannel',
  ]) {
    assert.equal(typeof program.methods[name], 'function', name);
  }
  const open = idl.instructions.find(({ name }) => name === 'open_channel');
  assert.equal(open.accounts.length, 11);
  assert.deepEqual(open.args.map(({ name }) => name),
    ['sequence', 'channel_id', 'deposit', 'expires_at', 'max_fee_bps', 'expected_manifest_hash']);
  const amount = 300000n;
  const data = Buffer.from(program.coder.instruction.encode('openChannel', {
    sequence: 0n, channelId: Array(32).fill(1), deposit: amount, expiresAt: 2000n,
    maxFeeBps: 250, expectedManifestHash: Array(32).fill(2),
  }));
  assert.equal(data.length, 98);
  assert.equal(data.readBigUInt64LE(48), amount);
  assert.equal(data.readUInt16LE(64), 250);
  assert.deepEqual(data.subarray(66), Buffer.alloc(32, 2));
});

const loadProgram = () => {
  try {
    const idl = JSON.parse(readFileSync(new URL('../target/idl/inference_marketplace.json', import.meta.url)));
    return new Program(idl, new AnchorProvider('http://127.0.0.1:8899', { address: SYSTEM }));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return null;
  }
};

const zeros = (length) => Array(length).fill(0);
const padded = (text, length) => Array.from(Buffer.concat([Buffer.from(text), Buffer.alloc(length - Buffer.byteLength(text))]));
const emptyGrant = { label: 0, expiresAt: 0n, evidenceHash: zeros(32), grantedAt: 0n, grantedBy: SYSTEM, epoch: 0n };
const grant = (label, expiresAt, epoch, fill = 7) => ({
  label, expiresAt, evidenceHash: Array(32).fill(fill), grantedAt: 100n, grantedBy: SYSTEM, epoch,
});
const trustAccount = (provider, grants = [], info = {}, infoSetAt = 0n) => ({
  provider,
  grants: Array.from({ length: 8 }, (_, index) => grants[index] ?? emptyGrant),
  info: {
    operator: padded(info.operator ?? '', 64), jurisdiction: padded(info.jurisdiction ?? '', 2),
    website: padded(info.website ?? '', 96), note: padded(info.note ?? '', 160),
  },
  infoSetAt,
  infoSetBy: SYSTEM,
});
const vocabularyOf = (...names) => names.map((name, id) => ({ id, name, meaning: `${name} meaning` }));

// A program object that reads from memory: the real IDL coder, a fake RPC, no network.
function fakeProgram(real, entries, { failReads = false } = {}) {
  const byAddress = new Map(entries.map((entry) => [entry.address, entry]));
  const all = (name) => async () => entries.filter((entry) => entry.name === name)
    .map(({ address, value }) => ({ address, data: value }));
  const rpc = {
    getAccountInfo: (key) => ({
      send: async () => {
        if (failReads) throw new Error('RPC unavailable');
        const entry = byAddress.get(key);
        if (!entry) return { value: null };
        const bytes = Buffer.from(await real.coder.accounts.encode(entry.name, entry.value));
        return { value: { owner: real.address, executable: false, data: [bytes.toString('base64'), 'base64'] } };
      },
    }),
  };
  return {
    address: real.address, idl: real.idl, coder: real.coder, provider: { rpc },
    account: Object.fromEntries(['labelDef', 'provider', 'providerTrust', 'providerStats']
      .map((name) => [name, { all: failReads ? async () => { throw new Error('RPC unavailable'); } : all(name) }])),
  };
}

async function marketFixture(real, { curator = true, curatorEpoch = 1n } = {}) {
  const keys = (await Promise.all(Array.from({ length: 8 }, () => generateKeyPairSigner()))).map(({ address }) => address);
  const [admin, guardian, verifier, curatorKey, p1, p2, p3, other] = keys;
  const config = {
    version: 1, admin, guardian, verifier, treasury: admin, mint: other, verifierEpoch: 1n, feeBps: 250,
    pendingFeeBps: 0, feeActivatesAt: 0n, paused: false, curator: curator ? curatorKey : SYSTEM, curatorEpoch,
    labelCount: 3, maxChannelDeposit: 0n, windowInflowCap: 0n, windowDurationSecs: 0n, windowStartedAt: 0n,
    windowInflowUsed: 0n, pqGuardEnabled: false, reserved: zeros(15),
  };
  const entry = async (name, address, value) => ({ name, address, value });
  const configEntry = await entry('config', await configPda(real.address), config);
  const labelEntries = await Promise.all(vocabularyOf('soc2', 'hipaa', 'iso27001').map(async ({ id, name, meaning }) =>
    entry('labelDef', await labelPda(real.address, name), { id, name: padded(name, 16), meaning: padded(meaning, 64) })));
  const record = (provider, banned = false) => ({
    provider, manifestHash: zeros(32), evidenceHash: zeros(32), expiresAt: 5_000n, verifierEpoch: 1n, banned,
    reserved: zeros(16),
  });
  return { admin, guardian, verifier, curator: curatorKey, p1, p2, p3, other, config, configEntry, labelEntries, record };
}

const providerEntries = async (real, provider, { trust, stats, banned = false } = {}, record) => [
  { name: 'provider', address: await providerPda(real.address, provider), value: record(provider, banned) },
  ...(trust ? [{ name: 'providerTrust', address: await trustPda(real.address, provider), value: trust }] : []),
  ...(stats ? [{ name: 'providerStats', address: await statsPda(real.address, provider), value: stats }] : []),
];

test('the vocabulary is read from chain, one account per label, sorted by id', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const m = await marketFixture(real);
  const entries = [m.configEntry, ...m.labelEntries.reverse()];
  assert.deepEqual(await fetchVocabulary(fakeProgram(real, entries)), vocabularyOf('soc2', 'hipaa', 'iso27001'));
  assert.deepEqual(await fetchVocabulary(fakeProgram(real, [m.configEntry])), []);
});

test('fetchTrust names labels from the vocabulary and marks lapsed, voided and no-curator', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const now = 1_000n;
  const trust = (provider) => trustAccount(provider, [
    grant(0, 2_000n, 2n, 1), grant(1, 500n, 2n, 2), grant(2, 2_000n, 1n, 3),
  ]);
  const m = await marketFixture(real, { curatorEpoch: 2n });
  const vocabulary = vocabularyOf('soc2', 'hipaa', 'iso27001');
  const entries = async (config) => [
    { ...m.configEntry, value: config },
    ...await Promise.all(vocabulary.map(async ({ name, id, meaning }) => ({
      name: 'labelDef', address: await labelPda(real.address, name),
      value: { id, name: padded(name, 16), meaning: padded(meaning, 64) },
    }))),
    ...await providerEntries(real, m.p1, { trust: trust(m.p1) }, m.record),
  ];

  const live = await fetchTrust(fakeProgram(real, await entries(m.config)), m.p1, { now });
  assert.deepEqual(live.labels.map(({ name, id }) => [name, id]), [['soc2', 0], ['hipaa', 1], ['iso27001', 2]]);
  assert.deepEqual(live.labels.map(({ current, lapsed, voided }) => [current, lapsed, voided]),
    [[true, false, false], [false, true, false], [false, false, true]]);
  assert.equal(live.curatorAppointed, true);
  assert.equal(live.labels[0].evidenceHash, '01'.repeat(32));
  assert.equal(live.labels[0].expiresAt, 2_000n);
  assert.deepEqual(checkLabels(live.labels, ['soc2', 'hipaa', 'iso27001'], now), {
    ok: false, unmet: [{ label: 'hipaa', reason: 'lapsed' }, { label: 'iso27001', reason: 'voided' }],
  });

  const none = await fetchTrust(fakeProgram(real, await entries({ ...m.config, curator: SYSTEM })), m.p1, { now });
  assert.equal(none.curatorAppointed, false);
  assert.deepEqual(none.labels.map(({ current }) => current), [false, false, false]);
  assert.deepEqual(checkLabels(none.labels, ['soc2'], now), { ok: false, unmet: [{ label: 'soc2', reason: 'no-curator' }] });
});

test('fetchTrust on a provider with no record returns no labels, and a failed read is an error', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const m = await marketFixture(real);
  const entries = [m.configEntry, ...await providerEntries(real, m.p1, {}, m.record)];
  assert.deepEqual(await fetchTrust(fakeProgram(real, entries), m.p1, { vocabulary: [], now: 1n }),
    { labels: [], info: null, curatorAppointed: true });
  assert.deepEqual(await fetchStats(fakeProgram(real, entries), m.p1), {
    feeUnits: 0n, feeBearingUnits: 0n, firstFeeAt: 0n, banCount: 0, lastBanAt: 0n,
  });
  await assert.rejects(fetchTrust(fakeProgram(real, entries, { failReads: true }), m.p1), /RPC unavailable/);
  const other = trustAccount(m.p2, [grant(0, 2_000n, 1n)]);
  const wrong = [m.configEntry, { name: 'providerTrust', address: await trustPda(real.address, m.p1), value: other }];
  await assert.rejects(fetchTrust(fakeProgram(real, wrong), m.p1, { vocabulary: [] }), /another provider/);
});

test('curator text is reduced to printable ASCII before it is returned', async (t) => {
  assert.equal(printable(Buffer.from('Acme\x1b[2J Corp\0hidden')), 'Acme[2J Corp');
  assert.equal(printable(Uint8Array.of(0x41, 0x0a, 0x09, 0x7f, 0x80, 0xff, 0xc3, 0x89, 0x42, 0, 0x43)), 'AB');
  assert.equal(printable(new Uint8Array(8)), '');
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const m = await marketFixture(real);
  const trust = trustAccount(m.p1, [], {
    operator: 'Acme\x1b[31m Corp', jurisdiction: 'U\x07', website: 'https://acme.example/\x1b]0;x', note: 'line\nbreak\0tail',
  }, 50n);
  const entries = [m.configEntry, ...await providerEntries(real, m.p1, { trust }, m.record)];
  const { info } = await fetchTrust(fakeProgram(real, entries), m.p1, { vocabulary: [], now: 1n });
  assert.deepEqual(info, {
    operator: 'Acme[31m Corp', jurisdiction: 'U', website: 'https://acme.example/]0;x', note: 'linebreak',
    setAt: 50n, setBy: SYSTEM,
  });
  for (const value of Object.values(statedView({ labels: [], info, curatorAppointed: true }).info)) {
    assert.doesNotMatch(String(value), /[\x00-\x1f\x7f-\xff]/);
  }
  const hostile = [{ name: 'labelDef', address: await labelPda(real.address, 'soc2'),
    value: { id: 0, name: padded('soc2', 16), meaning: padded('SOC 2\x1b[2J\0', 64) } }];
  const [definition] = await fetchVocabulary(fakeProgram(real, hostile));
  assert.equal(definition.meaning, 'SOC 2[2J');
});

test('listProviders returns nothing without a config and filters by labels, fees and bans', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const now = 1_000n;
  const m = await marketFixture(real);
  assert.deepEqual(await listProviders(fakeProgram(real, []), {}, now), []);
  assert.deepEqual(await listProviders(fakeProgram(real, []), { requireLabels: ['soc2'] }, now), []);

  const stats = (provider, feeUnits, banCount) => ({
    provider, feeUnits, feeBearingUnits: feeUnits * 40n, firstFeeAt: feeUnits ? 600n : 0n, banCount, lastBanAt: banCount ? 700n : 0n,
  });
  const entries = [
    m.configEntry, ...m.labelEntries,
    ...await providerEntries(real, m.p1, { trust: trustAccount(m.p1, [grant(0, 2_000n, 1n)]), stats: stats(m.p1, 100n, 0) }, m.record),
    ...await providerEntries(real, m.p2, {
      trust: trustAccount(m.p2, [grant(0, 900n, 1n), grant(1, 2_000n, 1n)]), stats: stats(m.p2, 500n, 2), banned: true,
    }, m.record),
    ...await providerEntries(real, m.p3, {}, m.record),
  ];
  const program = fakeProgram(real, entries);
  const list = async (filters) => (await listProviders(program, filters, now)).map(({ provider }) => provider);
  const sorted = (...providers) => [...providers].sort();

  const rows = await listProviders(program, {}, now);
  assert.deepEqual(rows.map(({ provider }) => provider), sorted(m.p1, m.p2, m.p3));
  const row = rows.find(({ provider }) => provider === m.p1);
  assert.deepEqual(Object.keys(row), ['provider', 'available', 'banned', 'stated', 'counted']);
  assert.equal(row.available, true);
  assert.equal(rows.find(({ provider }) => provider === m.p2).available, false);
  assert.equal(rows.find(({ provider }) => provider === m.p2).banned, true);
  assert.deepEqual(row.stated.labels, [{
    name: 'soc2', expiresAt: isoTime(2_000n), current: true, lapsed: false, voided: false,
    evidenceHash: '07'.repeat(32), grantedAt: isoTime(100n), grantedBy: SYSTEM,
  }]);
  assert.equal(row.stated.source, 'curator');
  assert.deepEqual(row.counted, {
    source: 'program', feesPaid: '100', feeBearingSettled: '4000', firstFeeAt: isoTime(600n), bans: 0, lastBanAt: null,
  });
  assert.deepEqual(Object.keys(row.counted), ['source', 'feesPaid', 'feeBearingSettled', 'firstFeeAt', 'bans', 'lastBanAt']);
  assert.deepEqual(rows.find(({ provider }) => provider === m.p3).counted.feesPaid, '0');

  assert.deepEqual(await list({ requireLabels: ['soc2'] }), [m.p1]);
  assert.deepEqual(await list({ requireLabels: ['hipaa'] }), [m.p2]);
  assert.deepEqual(await list({ requireLabels: ['soc2', 'hipaa'] }), []);
  assert.deepEqual(await list({ requireLabels: ['iso27001'] }), []);
  assert.deepEqual(await list({ minFees: 200n }), [m.p2]);
  assert.deepEqual(await list({ minFees: 100n }), sorted(m.p1, m.p2));
  assert.deepEqual(await list({ maxBans: 1n }), sorted(m.p1, m.p3));
  assert.deepEqual(await list({ maxBans: 0 }), sorted(m.p1, m.p3));
  assert.deepEqual(await list({ requireLabels: ['soc2'], minFees: 50n, maxBans: 0n }), [m.p1]);
  assert.deepEqual(await list({ requireLabels: ['soc2'], minFees: 101n }), []);
  await assert.rejects(list({ requireLabels: ['nosuchlabel'] }), /not defined/);
  await assert.rejects(listProviders(fakeProgram(real, entries, { failReads: true }), { requireLabels: ['soc2'] }, now), /RPC unavailable/);
});

// One table for the pure checks. The CLI path is parseLabelPolicy, then checkLabels, then policyVerdict.
const entry = (name, expiresAt, { current = true, voided = false } = {}) => ({
  name, id: 0, expiresAt, current, lapsed: false, voided, evidenceHash: '', grantedAt: 0n, grantedBy: SYSTEM,
});
const NOW = 1_000n;
const POLICY_CASES = [
  // [description, policy text, labels, now, expected]
  ['no label held', 'soc2', [], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'not-granted' }] }],
  ['another label held', 'soc2', [entry('hipaa', 2_000n)], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'not-granted' }] }],
  ['current grant', 'soc2', [entry('soc2', 2_000n)], NOW, { ok: true }],
  ['expires one second after now', 'soc2', [entry('soc2', 1_001n)], NOW, { ok: true }],
  ['expires exactly now', 'soc2', [entry('soc2', 1_000n)], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] }],
  ['expired before now', 'soc2', [entry('soc2', 999n, { current: false })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] }],
  ['fetched current, lapsed since', 'soc2', [entry('soc2', 1_500n)], 1_500n, { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] }],
  ['voided by an epoch bump', 'soc2', [entry('soc2', 2_000n, { current: false, voided: true })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'voided' }] }],
  ['voided and lapsed', 'soc2', [entry('soc2', 500n, { current: false, voided: true })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'voided' }] }],
  ['no curator appointed', 'soc2', [entry('soc2', 2_000n, { current: false })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'no-curator' }] }],
  ['no curator and lapsed', 'soc2', [entry('soc2', 500n, { current: false })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] }],
  ['two labels, both current', 'soc2,hipaa', [entry('soc2', 2_000n), entry('hipaa', 2_000n)], NOW, { ok: true }],
  ['two labels, one lapsed', 'soc2,hipaa', [entry('soc2', 2_000n), entry('hipaa', 900n, { current: false })], NOW, { ok: false, unmet: [{ label: 'hipaa', reason: 'lapsed' }] }],
  ['unmet labels follow the policy order', 'hipaa,soc2', [], NOW, { ok: false, unmet: [{ label: 'hipaa', reason: 'not-granted' }, { label: 'soc2', reason: 'not-granted' }] }],
  ['stale voided slot beside a current grant', 'soc2', [entry('soc2', 2_000n, { current: false, voided: true }), entry('soc2', 3_000n)], NOW, { ok: true }],
  ['stale voided slot beside a lapsed grant', 'soc2', [entry('soc2', 2_000n, { current: false, voided: true }), entry('soc2', 900n, { current: false })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] }],
  ['only voided slots', 'soc2', [entry('soc2', 2_000n, { current: false, voided: true }), entry('soc2', 3_000n, { current: false, voided: true })], NOW, { ok: false, unmet: [{ label: 'soc2', reason: 'voided' }] }],
];

test('checkLabels and the CLI policy agree on one case table', () => {
  for (const [description, text, labels, now, expected] of POLICY_CASES) {
    const names = parseLabelPolicy(text);
    assert.deepEqual(checkLabels(labels, names, now), expected, description);
    const verdict = policyVerdict({ labels }, names, now);
    assert.deepEqual(verdict, {
      required: names, met: expected.ok, unmet: expected.ok ? [] : expected.unmet,
    }, description);
  }
  assert.deepEqual(checkLabels([], [], NOW), { ok: true });
  assert.deepEqual(checkLabels([entry('soc2', 2_000n)], ['soc2'], 1_000), { ok: true });
  assert.deepEqual(checkLabels([entry('soc2', 1_000n)], ['soc2'], 1_000), { ok: false, unmet: [{ label: 'soc2', reason: 'lapsed' }] });
});

test('parseLabelPolicy accepts the program grammar and rejects everything else', () => {
  const accepted = [
    ['soc2', ['soc2']], ['soc2,hipaa', ['soc2', 'hipaa']], ['ab', ['ab']], ['00', ['00']],
    ['abcdefghijklmnop', ['abcdefghijklmnop']], ['a1,b2,c3', ['a1', 'b2', 'c3']],
  ];
  for (const [text, names] of accepted) assert.deepEqual([...parseLabelPolicy(text)], names, text);
  const rejected = [
    '', ',', 'soc2,', ',soc2', 'soc2,,hipaa', 'soc2,soc2', 'SOC2', 'Soc2', 'soc-2', 'soc_2', 'soc 2', ' soc2', 'soc2 ',
    'soc2, hipaa', 'a', 'abcdefghijklmnopq', 'café', 'soc2\n', 'so\0c2', 'soc2;hipaa', '*',
  ];
  for (const text of rejected) assert.throws(() => parseLabelPolicy(text), /label/i, JSON.stringify(text));
  assert.throws(() => parseLabelPolicy(undefined));
  assert.throws(() => parseLabelPolicy(['soc2']));
});

test('the checks mirror is_current_grant on its own Rust case table', () => {
  const CURATOR = 'Curator1111111111111111111111111111111111';
  const MAX = 2n ** 63n - 1n;
  // [curator, grant epoch, current epoch, expires_at, now, current]
  const cases = [
    [CURATOR, 1n, 1n, 100n, 99n, true], [CURATOR, 1n, 1n, 100n, 100n, false], [CURATOR, 1n, 1n, 100n, 101n, false],
    [CURATOR, 1n, 1n, 0n, 0n, false], [CURATOR, 1n, 1n, 0n, -5n, false], [CURATOR, 1n, 2n, 100n, 99n, false],
    [CURATOR, 2n, 1n, 100n, 99n, false], [SYSTEM, 1n, 1n, 100n, 99n, false],
    [CURATOR, 1n, 1n, MAX, MAX - 1n, true], [CURATOR, 1n, 1n, MAX, MAX, false],
  ];
  for (const [curator, grantEpoch, epoch, expiresAt, now, current] of cases) {
    const config = { curator, curatorEpoch: epoch };
    const trust = trustAccount(SYSTEM, [{ ...grant(0, expiresAt, grantEpoch) }]);
    const read = readTrust(config, vocabularyOf('soc2'), trust, now);
    assert.equal(checkLabels(read.labels, ['soc2'], now).ok, current, JSON.stringify([grantEpoch, epoch, expiresAt, now].map(String)));
    assert.equal(read.labels.some((label) => label.current), current);
  }
});

test('the instruction builders match the generated interface: accounts, flags and data', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const idl = JSON.parse(readFileSync(new URL('../target/idl/inference_marketplace.json', import.meta.url)));
  const [admin, curator, payer, provider, channelKey, mint, treasury] =
    (await Promise.all(Array.from({ length: 7 }, () => generateKeyPairSigner()))).map(({ address }) => address);
  const program = real.address;
  const [config, governance, record, trust, stats, label] = await Promise.all([
    configPda(program), governancePda(program), providerPda(program, provider), trustPda(program, provider),
    statsPda(program, provider), labelPda(program, 'soc2'),
  ]);
  const role = ({ signer, writable }) => signer ? (writable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER)
    : writable ? AccountRole.WRITABLE : AccountRole.READONLY;
  const check = (built, name, expected, dataLength) => {
    const definition = idl.instructions.find((item) => item.name === name);
    assert.equal(built.programAddress, idl.address, name);
    assert.equal(built.accounts.length, definition.accounts.length, name);
    assert.deepEqual(built.accounts.map(({ address }) => address), expected, name);
    assert.deepEqual(built.accounts.map(({ role: value }) => value), definition.accounts.map(role), name);
    assert.deepEqual([...Buffer.from(built.data).subarray(0, 8)], definition.discriminator, name);
    assert.equal(built.data.length, dataLength, name);
  };

  check(await setCuratorInstruction(real, { authority: admin, curator, voidGrants: true }), 'set_curator',
    [config, admin, INSTRUCTIONS], 8 + 32 + 1);
  check(await defineLabelInstruction(real, { admin, payer, name: 'soc2', meaning: 'SOC 2 Type II' }), 'define_label',
    [config, admin, payer, label, INSTRUCTIONS, SYSTEM], 8 + 16 + 64);
  const evidenceHash = createHash('sha256').update('report').digest();
  const set = await setLabelInstruction(real, { curator, payer, provider, label: 0, expiresAt: 2_000n, evidenceHash });
  check(set, 'set_label', [config, curator, payer, record, trust, INSTRUCTIONS, SYSTEM], 8 + 1 + 8 + 32);
  assert.deepEqual(real.coder.instruction.decode(Buffer.from(set.data)).data, {
    label: 0, expiresAt: 2_000n, evidenceHash: [...evidenceHash],
  });
  check(await clearLabelInstruction(real, { curator, provider, label: 3 }), 'clear_label',
    [config, curator, trust, INSTRUCTIONS], 8 + 1);
  const info = await setProviderInfoInstruction(real, {
    curator, payer, provider, operator: 'Acme', jurisdiction: 'US', website: 'https://acme.example', note: 'note',
  });
  check(info, 'set_provider_info', [config, curator, payer, record, trust, INSTRUCTIONS, SYSTEM], 8 + 64 + 2 + 96 + 160);
  const guard = await requireLabelInstruction(real, { provider, label: 2 });
  check(guard, 'require_label', [config, record, trust], 8 + 1);
  assert.ok(guard.accounts.every(({ role: value }) => value === AccountRole.READONLY));

  const manifestHash = Buffer.alloc(32, 5);
  check(await registerProviderInstruction(real, { provider, manifestHash }), 'register_provider',
    [provider, record, SYSTEM, stats], 8 + 32);
  check(await setProviderBannedInstruction(real, { authority: admin, provider, banned: true }), 'set_provider_banned',
    [config, admin, record, stats, INSTRUCTIONS], 8 + 1);
  // Settlement names the fee vault, provider_payout PDA, and no treasury account.
  const state = { buyer: payer, mint, provider };
  const feeVault = await feeVaultPda(program, mint);
  const payoutPda = await providerPayoutPda(program, provider);
  const allowedMint = await allowedMintPda(program, mint);
  const settle = await settleInstruction(real, { channel: channelKey, state, cumulative: 700n });
  check(settle, 'settle', [
    channelKey, mint, await vaultPda(program, channelKey), await tokenAccount(provider, mint),
    feeVault, INSTRUCTIONS, TOKEN, stats, governance, payoutPda,
  ], 8 + 8);
  const treasuryTokens = await tokenAccount(treasury, mint);
  assert.ok(!settle.accounts.some(({ address }) => address === treasury || address === treasuryTokens));
  assert.deepEqual(idl.instructions.find(({ name }) => name === 'settle').accounts.map(({ name }) => name),
    ['channel', 'mint', 'channel_vault', 'provider_tokens', 'fee_vault', 'instructions', 'token_program', 'provider_stats', 'governance', 'provider_payout']);

  // Provider payout, rolling top-up, cooperative close, and Token-2022 USD mint registry.
  check(await setProviderPayoutInstruction(real, { provider, payoutOwner: curator }), 'set_provider_payout',
    [config, provider, record, payoutPda, SYSTEM], 8 + 32);
  check(await topUpChannelInstruction(real, {
    buyer: payer, channel: channelKey, state, additionalDeposit: 500n, newExpiresAt: 10_000n, tokenProgram: TOKEN_2022,
  }), 'top_up_channel', [
    config, payer, record, channelKey, mint, await tokenAccount(payer, mint, TOKEN_2022),
    await vaultPda(program, channelKey), TOKEN_2022, allowedMint,
  ], 8 + 8 + 8);
  check(await closeChannelInstruction(real, {
    channel: channelKey, state, cumulative: 700n, payoutOwner: curator, tokenProgram: TOKEN_2022,
  }), 'close_channel', [
    channelKey, payer, provider, mint, await vaultPda(program, channelKey),
    await tokenAccount(payer, mint, TOKEN_2022), await tokenAccount(curator, mint, TOKEN_2022),
    feeVault, TOKEN_2022, stats, payoutPda,
  ], 8 + 8);
  check(await registerMintInstruction(real, { authority: admin, payer, mint, tokenProgram: TOKEN_2022 }), 'register_mint',
    [config, admin, payer, mint, allowedMint, feeVault, INSTRUCTIONS, TOKEN_2022, SYSTEM], 8);
  check(await setMintEnabledInstruction(real, { authority: admin, mint, enabled: false }), 'set_mint_enabled',
    [config, admin, allowedMint, INSTRUCTIONS], 8 + 1);

  // Role rotation, timelocked treasury & admin handover, chain genesis pin, circuit breaker, and fee sweep.
  check(await setChainGenesisInstruction(real, {
    authority: admin, chainGenesis: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
  }), 'set_chain_genesis', [config, governance, admin, INSTRUCTIONS], 8 + 32);
  check(await setPausedInstruction(real, { authority: admin, paused: true }), 'set_paused',
    [config, admin, INSTRUCTIONS], 8 + 1);
  check(await setFeeInstruction(real, { authority: admin, feeBps: 500 }), 'set_fee',
    [config, admin, INSTRUCTIONS], 8 + 2);
  check(await setVerifierInstruction(real, { authority: admin, verifier: provider }), 'set_verifier',
    [config, admin, INSTRUCTIONS], 8 + 32);
  check(await setGuardianInstruction(real, { authority: admin, guardian: curator }), 'set_guardian',
    [config, admin, INSTRUCTIONS], 8 + 32);
  check(await proposeTreasuryInstruction(real, { authority: admin, treasury }), 'propose_treasury',
    [config, governance, admin, INSTRUCTIONS], 8 + 32);
  check(await applyTreasuryInstruction(real, { authority: admin }), 'apply_treasury',
    [config, governance, admin, INSTRUCTIONS], 8);
  const propose = await proposeAdminInstruction(real, { authority: admin, admin: curator });
  check(propose, 'propose_admin', [config, governance, admin, INSTRUCTIONS], 8 + 32);
  assert.deepEqual(real.coder.instruction.decode(Buffer.from(propose.data)).data, { admin: curator });
  const cancel = await proposeAdminInstruction(real, { authority: admin, admin: SYSTEM });
  assert.deepEqual(real.coder.instruction.decode(Buffer.from(cancel.data)).data, { admin: SYSTEM });
  check(await acceptAdminInstruction(real, { authority: curator }), 'accept_admin',
    [config, governance, curator, INSTRUCTIONS], 8);
  check(await setCircuitBreakerInstruction(real, {
    authority: admin, maxChannelDeposit: 1_000n, windowInflowCap: 5_000n, windowDurationSecs: 3_600n,
  }), 'set_circuit_breaker', [config, admin, INSTRUCTIONS], 8 + 8 + 8 + 8);
  check(await withdrawFeesInstruction(real, { mint, treasury }), 'withdraw_fees',
    [config, mint, feeVault, treasuryTokens, TOKEN], 8);
  assert.deepEqual(
    idl.instructions.find(({ name }) => name === 'initialize').accounts.map(({ name }) => name),
    ['config', 'governance', 'upgrade_authority', 'program_data', 'mint', 'fee_vault', 'token_program', 'system_program']);

  // Export payload for Squads v4 Transaction Builder preserves exact program, accounts, and data.
  const exported = exportInstructionsForMultisig([propose], {
    authority: admin, feePayer: payer, summary: { action: 'propose-admin' }, network: 'devnet',
  });
  assert.equal(exported.format, 'untethered-multisig-v1');
  assert.equal(exported.instructions.length, 1);
  assert.equal(exported.instructions[0].dataBase64, Buffer.from(propose.data).toString('base64'));

  // open_channel has eleven accounts (including allowed_mint) and 98 data bytes, and the guard's discriminator matches the rings pin.
  const open = idl.instructions.find((item) => item.name === 'open_channel');
  assert.equal(open.accounts.length, 11);
  assert.deepEqual(open.discriminator, [...createHash('sha256').update('global:open_channel').digest().subarray(0, 8)]);
  assert.deepEqual(idl.instructions.find((item) => item.name === 'require_label').discriminator,
    [...createHash('sha256').update('global:require_label').digest().subarray(0, 8)]);
});

test('decodeProgramData and auditGovernanceState detect EOA authorities and role collisions', async () => {
  const [eoa, verifier] = (await Promise.all([generateKeyPairSigner(), generateKeyPairSigner()])).map(({ address }) => address);
  const [upgradePda, adminPda, guardianPda, treasuryPda, curatorPda] = await Promise.all([
    pda(eoa, 'upgrade'), pda(eoa, 'admin'), pda(eoa, 'guardian'), pda(eoa, 'treasury'), pda(eoa, 'curator'),
  ]);
  const encodePd = (authority) => {
    const buf = Buffer.alloc(45);
    buf.writeUInt32LE(3, 0);
    buf.writeBigUInt64LE(42n, 4);
    if (authority) {
      buf[12] = 1;
      Buffer.from(getAddressEncoder().encode(authority)).copy(buf, 13);
    }
    return { owner: UPGRADE_LOADER, data: [buf.toString('base64'), 'base64'] };
  };
  const decoded = decodeProgramData(encodePd(upgradePda));
  assert.deepEqual(decoded, { slot: 42n, upgradeAuthority: upgradePda, immutable: false });
  assert.deepEqual(decodeProgramData(encodePd(null)), { slot: 42n, upgradeAuthority: null, immutable: true });

  const baseConfig = {
    version: 1, admin: adminPda, guardian: guardianPda, verifier, curator: curatorPda,
    treasury: treasuryPda, verifierEpoch: 1n, curatorEpoch: 1n, paused: false, feeBps: 250,
    pendingFeeBps: 0, feeActivatesAt: 0n, maxChannelDeposit: 0n, windowInflowCap: 0n, windowDurationSecs: 0n,
  };
  const baseGov = {
    version: 1, pendingAdmin: SYSTEM, adminActivatesAt: 0n, adminExpiresAt: 0n,
    pendingTreasury: SYSTEM, treasuryActivatesAt: 0n,
  };
  const ok = auditGovernanceState({ programData: decoded, config: baseConfig, governance: baseGov });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.issues, []);

  // EOA upgrade authority and shared upgrade==admin both flag issues.
  const badEoa = auditGovernanceState({
    programData: decodeProgramData(encodePd(eoa)), config: baseConfig, governance: baseGov,
  });
  assert.equal(badEoa.ok, false);
  assert.ok(badEoa.issues.some((msg) => /on-curve EOA/i.test(msg)));

  const shared = auditGovernanceState({
    programData: decodeProgramData(encodePd(adminPda)), config: baseConfig, governance: baseGov,
  });
  assert.equal(shared.ok, false);
  assert.ok(shared.issues.some((msg) => /equals Config\.admin/i.test(msg)));
});

test('the fee vault address is derived from the mint, as the IDL seeds define', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const idl = JSON.parse(readFileSync(new URL('../target/idl/inference_marketplace.json', import.meta.url)));
  const initialize = idl.instructions.find(({ name }) => name === 'initialize');
  assert.deepEqual(initialize.accounts.find(({ name }) => name === 'fee_vault').pda.seeds,
    [{ kind: 'const', value: [...Buffer.from('fees')] }, { kind: 'account', path: 'mint' }]);
  const [mint, other] = (await Promise.all(Array.from({ length: 2 }, () => generateKeyPairSigner()))).map(({ address }) => address);
  const vault = await feeVaultPda(real.address, mint);
  assert.equal(vault, await pda(real.address, 'fees', Buffer.from(getAddressEncoder().encode(mint))));
  assert.notEqual(vault, await feeVaultPda(real.address, other));
  assert.notEqual(vault, await vaultPda(real.address, mint));
});

test('a label address is derived from the name zero-padded to 16 bytes, as the IDL seeds define', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const idl = JSON.parse(readFileSync(new URL('../target/idl/inference_marketplace.json', import.meta.url)));
  const define = idl.instructions.find(({ name }) => name === 'define_label');
  assert.deepEqual(define.accounts.find(({ name }) => name === 'label_def').pda.seeds,
    [{ kind: 'const', value: [...Buffer.from('label')] }, { kind: 'arg', path: 'name' }]);
  assert.deepEqual(define.args[0], { name: 'name', type: { array: ['u8', 16] } });
  const padded16 = Buffer.concat([Buffer.from('soc2'), Buffer.alloc(12)]);
  const address = await labelPda(real.address, 'soc2');
  assert.equal(address, await pda(real.address, 'label', padded16));
  assert.notEqual(address, await pda(real.address, 'label', 'soc2'));
  assert.notEqual(address, await labelPda(real.address, 'soc3'));
});

test('label and information inputs are checked against the program grammar before a transaction is built', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const [admin, curator, provider] = (await Promise.all(Array.from({ length: 3 }, () => generateKeyPairSigner()))).map(({ address }) => address);
  for (const name of ['SOC2', 'soc-2', 'a', '', 'abcdefghijklmnopq']) {
    await assert.rejects(defineLabelInstruction(real, { admin, name, meaning: 'ok' }), /label name/i, name);
    assert.throws(() => labelPda(real.address, name));
  }
  for (const meaning of ['', undefined, 'two\nlines', 'x'.repeat(65), 'café']) {
    await assert.rejects(defineLabelInstruction(real, { admin, name: 'soc2', meaning }));
  }
  const info = { curator, provider, operator: 'Acme', jurisdiction: 'US', website: 'https://acme.example', note: 'n' };
  await setProviderInfoInstruction(real, info);
  await setProviderInfoInstruction(real, { curator, provider });
  for (const bad of [
    { operator: 'x'.repeat(65) }, { operator: 'a\x1bb' }, { jurisdiction: 'us' }, { jurisdiction: 'USA' }, { jurisdiction: 'U' },
    { website: 'http://acme.example' }, { website: 'https://' + 'a'.repeat(90) }, { website: 'https://a\nb' }, { note: 'x'.repeat(161) },
  ]) {
    await assert.rejects(setProviderInfoInstruction(real, { ...info, ...bad }), /must/, JSON.stringify(bad));
  }
});

test('expiry is a UTC date, taken as 00:00:00Z, within 400 days', () => {
  assert.equal(parseExpiryDate('2027-09-30'), BigInt(Date.UTC(2027, 8, 30) / 1000));
  assert.equal(isoTime(parseExpiryDate('2027-09-30')), '2027-09-30T00:00:00Z');
  assert.equal(parseExpiryDate('2028-02-29'), BigInt(Date.UTC(2028, 1, 29) / 1000));
  for (const bad of ['2027-9-30', '2027-02-30', '2027-13-01', '2027-09-30T00:00:00Z', '2027-09-30 ', '30-09-2027', '', '0099-01-01', undefined]) {
    assert.throws(() => parseExpiryDate(bad), /YYYY-MM-DD/, String(bad));
  }
  checkLabelWindow(1_001n, 1_000n);
  checkLabelWindow(1_000n + 400n * 86_400n, 1_000n);
  assert.throws(() => checkLabelWindow(1_000n, 1_000n), /400 days/);
  assert.throws(() => checkLabelWindow(1_001n + 400n * 86_400n - 1n + 1n, 1_000n), /400 days/);
});

test('evidence is hashed from the file and compared with the stored hash', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'untethered-evidence-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const path = join(folder, 'report.pdf');
  await writeFile(path, 'audit report v1');
  const hash = await hashFile(path);
  assert.equal(hash.length, 32);
  assert.deepEqual(hash, createHash('sha256').update('audit report v1').digest());
  const stored = hash.toString('hex');
  assert.equal(sameHash(stored, hash), true);
  await writeFile(path, 'audit report v2');
  assert.equal(sameHash(stored, await hashFile(path)), false);
  assert.equal(sameHash('', hash), false);
  assert.equal(sameHash(stored.toUpperCase(), hash), false);
  assert.equal(sameHash('00'.repeat(32), hash), false);
  await assert.rejects(hashFile(join(folder, 'missing.pdf')), /Cannot read the evidence file/);
});

test('counts are shown as decimal strings and ISO times with no score and no token count', () => {
  const counted = countedView(readStats({
    feeUnits: 17n, feeBearingUnits: 700n, firstFeeAt: 1_800_000_000n, banCount: 1, lastBanAt: 0n,
  }));
  assert.deepEqual(counted, {
    source: 'program', feesPaid: '17', feeBearingSettled: '700', firstFeeAt: '2027-01-15T08:00:00Z', bans: 1, lastBanAt: null,
  });
  assert.equal(countedView(readStats(null)).firstFeeAt, null);
  assert.equal(countedView(readStats({ feeUnits: 2n ** 64n - 1n, feeBearingUnits: 0n, firstFeeAt: 0n, banCount: 0, lastBanAt: 0n })).feesPaid,
    '18446744073709551615');
  assert.doesNotMatch(JSON.stringify(counted), /token|score/i);
});

function jsonTransaction({ instructions, inner = {}, signature, slot, blockTime, err = null, loaded = [] }) {
  const all = [...instructions, ...Object.values(inner).flat()];
  const keys = [...new Set(all.flatMap((ix) => [ix.programAddress, ...ix.accounts.map(({ address }) => address)]))];
  const lookups = keys.filter((key) => loaded.includes(key));
  const ordered = [...keys.filter((key) => !lookups.includes(key)), ...lookups];
  const compile = (ix) => ({
    programIdIndex: ordered.indexOf(ix.programAddress),
    accounts: ix.accounts.map(({ address }) => ordered.indexOf(address)),
    data: getBase58Decoder().decode(ix.data),
  });
  return {
    slot, blockTime,
    meta: {
      err,
      innerInstructions: Object.entries(inner).map(([index, list]) => ({ index: Number(index), instructions: list.map(compile) })),
      loadedAddresses: { writable: [], readonly: lookups },
    },
    transaction: {
      signatures: [signature],
      message: { accountKeys: ordered.slice(0, ordered.length - lookups.length), instructions: instructions.map(compile) },
    },
  };
}

test('label history is decoded from instruction data: oldest first, successful only, this provider only', async (t) => {
  const real = loadProgram();
  if (!real) return t.skip('Build the Anchor IDL first');
  const [curator, provider, other, wrapper, buyer] =
    (await Promise.all(Array.from({ length: 5 }, () => generateKeyPairSigner()))).map(({ address }) => address);
  const trust = await trustPda(real.address, provider);
  const vocabulary = vocabularyOf('soc2', 'hipaa');
  const evidence = (fill) => Buffer.alloc(32, fill);
  const set = (who, which, label, expiresAt, fill) => setLabelInstruction(real, { curator: who, provider: which, label, expiresAt, evidenceHash: evidence(fill) });
  const first = await set(curator, provider, 0, 2_000_000_000n, 1);
  const info = await setProviderInfoInstruction(real, {
    curator, provider, operator: 'Acme Compute', jurisdiction: 'US', website: 'https://acme.example', note: 'EU region',
  });
  const clear = await clearLabelInstruction(real, { curator, provider, label: 0 });
  const failed = await set(curator, provider, 1, 2_100_000_000n, 9);
  const elsewhere = await set(curator, other, 0, 2_000_000_000n, 2);
  const viaWrapper = await set(wrapper, provider, 1, 2_000_000_000n, 3);
  const guard = await requireLabelInstruction(real, { provider, label: 0 });
  const open = {
    programAddress: real.address,
    accounts: [{ address: buyer, role: AccountRole.WRITABLE_SIGNER }, { address: trust, role: AccountRole.READONLY }],
    data: await real.coder.instruction.encode('openChannel', {
      sequence: 0n, channelId: zeros(32), deposit: 1n, expiresAt: 2n, maxFeeBps: 0, expectedManifestHash: zeros(32),
    }),
  };
  const wrapped = { programAddress: wrapper, accounts: [{ address: wrapper, role: AccountRole.READONLY_SIGNER }], data: Uint8Array.of(1) };
  const stranger = { programAddress: wrapper, accounts: [{ address: trust, role: AccountRole.READONLY }], data: first.data };

  const newestFirst = [
    jsonTransaction({ instructions: [clear], signature: 'sig-clear', slot: 30n, blockTime: 1_800_000_030n }),
    jsonTransaction({ instructions: [failed], signature: 'sig-failed', slot: 25n, blockTime: 1_800_000_025n, err: { InstructionError: [0, 'Custom'] } }),
    jsonTransaction({ instructions: [info], signature: 'sig-info', slot: 20n, blockTime: 1_800_000_020n, loaded: [trust] }),
    jsonTransaction({ instructions: [wrapped], inner: { 0: [viaWrapper] }, signature: 'sig-cpi', slot: 18n, blockTime: 1_800_000_018n }),
    jsonTransaction({ instructions: [elsewhere], signature: 'sig-other', slot: 15n, blockTime: 1_800_000_015n }),
    jsonTransaction({ instructions: [guard, open, stranger], signature: 'sig-open', slot: 12n, blockTime: 1_800_000_012n }),
    jsonTransaction({ instructions: [first], signature: 'sig-first', slot: 10n, blockTime: 1_800_000_010n }),
  ];
  const events = decodeLabelHistory(real, trust, newestFirst, vocabulary);
  assert.deepEqual(events.map(({ signature, action }) => [signature, action]), [
    ['sig-first', 'set-label'], ['sig-cpi', 'set-label'], ['sig-info', 'set-provider-info'], ['sig-clear', 'clear-label'],
  ]);
  const [setEvent, cpiEvent, infoEvent, clearEvent] = events;
  assert.deepEqual(setEvent, {
    time: isoTime(1_800_000_010n), slot: 10n, signature: 'sig-first', signer: curator, action: 'set-label', cpi: false,
    label: 'soc2', labelId: 0, expiresAt: isoTime(2_000_000_000n), evidenceHash: '01'.repeat(32), info: null,
  });
  assert.equal(cpiEvent.signer, wrapper);
  assert.equal(cpiEvent.cpi, true);
  assert.equal(cpiEvent.label, 'hipaa');
  assert.equal(cpiEvent.evidenceHash, '03'.repeat(32));
  assert.deepEqual(infoEvent.info, { operator: 'Acme Compute', jurisdiction: 'US', website: 'https://acme.example', note: 'EU region' });
  assert.equal(infoEvent.label, null);
  assert.equal(infoEvent.evidenceHash, null);
  assert.deepEqual([clearEvent.label, clearEvent.expiresAt, clearEvent.evidenceHash], ['soc2', null, null]);
  assert.equal(clearEvent.signer, curator);

  // Same slot: the transaction listed later in a newest-first list happened first.
  const sameSlot = decodeLabelHistory(real, trust, [
    jsonTransaction({ instructions: [clear], signature: 'sig-b', slot: 40n, blockTime: 1_800_000_040n }),
    jsonTransaction({ instructions: [first], signature: 'sig-a', slot: 40n, blockTime: 1_800_000_040n }),
  ], vocabulary);
  assert.deepEqual(sameSlot.map(({ signature }) => signature), ['sig-a', 'sig-b']);
  // A label missing from the vocabulary keeps its id; an empty history is an empty list.
  assert.deepEqual(decodeLabelHistory(real, trust, newestFirst.slice(-1), []).map(({ label, labelId }) => [label, labelId]), [[null, 0]]);
  assert.deepEqual(decodeLabelHistory(real, trust, [], vocabulary), []);
  assert.deepEqual(decodeLabelHistory(real, trust, [null, { slot: 1n, blockTime: 1n, meta: null, transaction: {} }], vocabulary), []);
});

test('the usage text lists every command a buyer, curator or admin needs for labels', () => {
  const usage = execFileSync(process.execPath, [new URL('./cli.mjs', import.meta.url).pathname, 'help'], { encoding: 'utf8' });
  for (const command of ['set-curator', 'define-label', 'labels', 'label ', 'unlabel', 'provider-info', 'label-history', 'verify-evidence']) {
    assert.match(usage, new RegExp(`^  ${command}`, 'm'), command);
  }
  assert.match(usage, /--require-labels/);
  assert.match(usage, /--min-fees/);
  assert.match(usage, /--max-bans/);
});

test('the usage text lists the role rotation, timelocked handover, circuit breaker, multisig and audit commands', () => {
  const usage = execFileSync(process.execPath, [new URL('./cli.mjs', import.meta.url).pathname, 'help'], { encoding: 'utf8' });
  for (const line of [
    'verify-governance', 'set-guardian --guardian VAULT_PDA', 'propose-treasury --treasury ADDRESS',
    'apply-treasury', 'propose-admin --admin VAULT_PDA', 'accept-admin', 'set-circuit-breaker', 'withdraw-fees',
  ]) {
    assert.match(usage, new RegExp(`^  ${line}`, 'm'), line);
  }
  assert.match(usage, /--export-tx/);
});

test('voucherMessage matches shared cross-language conformance vectors', () => {
  const fixture = JSON.parse(readFileSync(new URL('../fixtures/protocol-conformance.json', import.meta.url), 'utf8'));
  assert.ok(fixture.vouchers.length > 0);
  for (const entry of fixture.vouchers) {
    const actual = Buffer.from(
      voucherMessage(entry.chainGenesis, entry.program, entry.channel, Buffer.from(entry.channelIdHex, 'hex'), BigInt(entry.cumulative)),
    ).toString('hex');
    assert.equal(actual, entry.expectedMessageHex, entry.name);
  }
});

test('channel renewal reaches the signer check without sending a transaction', () => {
  const cli = new URL('./cli.mjs', import.meta.url).pathname;
  assert.throws(() => execFileSync(process.execPath, [cli, 'top-up', '--ttl', '600'], {
    env: { ...process.env, ANCHOR_WALLET: '' }, stdio: 'pipe',
  }), (error) => error.status === 1 && /Set ANCHOR_WALLET or --wallet/.test(error.stderr.toString()));
});
