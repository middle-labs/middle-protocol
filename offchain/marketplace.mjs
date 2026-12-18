import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import {
  AccountRole, address, getAddressDecoder, getAddressEncoder, getProgramDerivedAddress, getPublicKeyFromAddress,
  isOffCurveAddress, signBytes, verifySignature,
} from '@solana/kit';

export const SYSTEM = '11111111111111111111111111111111';
export const TOKEN = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const TOKEN_2022 = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
export const ATA = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export const MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const UPGRADE_LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
export const INSTRUCTIONS = 'Sysvar1nstructions1111111111111111111111111';
export const ED25519 = 'Ed25519SigVerify111111111111111111111111111';
export const DEVNET_USDC = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
export const MAINNET_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
export const MODEL = 'sentiment-v1';
export const REDEMPTION_BUFFER = 60n;

const U64_MAX = 2n ** 64n - 1n;
const addressBytes = (value) => Buffer.from(getAddressEncoder().encode(address(value)));

export function units(value, label = 'Amount') {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > U64_MAX) {
    throw new Error(`${label} must be an unsigned 64-bit integer in base units`);
  }
  return BigInt(value);
}

export function u64(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64LE(value);
  return bytes;
}

export function exactFields(value, fields) {
  return value !== null && typeof value === 'object' &&
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key));
}

const REST_MANIFEST_VERSION = 3;

/** Whether loaded provider terms came from a metered REST manifest rather than a legacy one. */
export const isRestManifest = (terms) => terms?.version === REST_MANIFEST_VERSION;

export async function loadManifest(path) {
  const value = JSON.parse(await readFile(path, 'utf8'));
  // Legacy manifests carry no version. The protocol decodes the rest and rejects retired or unknown versions.
  if (value?.version !== undefined) {
    const { decodeManifest, hashManifest, proximusAdmissionHash, zdeAdmissionHash } = await import('@untethered-router/protocol');
    const manifest = decodeManifest(value);
    const admissionHash = manifest.privacy.tier === 'zde'
      ? zdeAdmissionHash(manifest)
      : manifest.privacy.tier === 'attested-e2ee' && manifest.privacy.backend === 'proximus'
        ? proximusAdmissionHash(manifest)
        : undefined;
    return {
      ...manifest,
      hash: hashManifest(manifest),
      ...(admissionHash ? { admissionHash } : {}),
    };
  }
  if (
    !exactFields(value, ['provider', 'host', 'port', 'model', 'pcr0', 'pcr3', 'priceUnits']) ||
    value.model !== MODEL ||
    typeof value.host !== 'string' ||
    !(isIP(value.host) || /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(value.host)) ||
    !Number.isInteger(value.port) || value.port < 1 || value.port > 65535 ||
    ![value.pcr0, value.pcr3].every((pcr) => typeof pcr === 'string' && /^[a-f0-9]{96}$/.test(pcr)) ||
    units(value.priceUnits, 'Price') === 0n
  ) {
    throw new Error('Invalid provider manifest');
  }
  const manifest = { ...value, provider: address(value.provider), host: value.host.toLowerCase() };
  const terms = ['untethered-provider-v1', manifest.provider, manifest.host, manifest.port,
    manifest.model, manifest.pcr0, manifest.pcr3, manifest.priceUnits];
  return { ...manifest, hash: createHash('sha256').update(JSON.stringify(terms)).digest() };
}

export async function pda(programAddress, ...seeds) {
  const [derived] = await getProgramDerivedAddress({
    programAddress,
    seeds: seeds.map((seed) => typeof seed === 'string' ? Buffer.from(seed) : seed),
  });
  return derived;
}

export const configPda = (program) => pda(program, 'config');
export const governancePda = (program) => pda(program, 'governance');
export const providerPda = (program, provider) => pda(program, 'provider', addressBytes(provider));
export const buyerPda = (program, buyer) => pda(program, 'buyer', addressBytes(buyer));
export const channelPda = (program, buyer, sequence) =>
  pda(program, 'channel', addressBytes(buyer), u64(sequence));
export const vaultPda = (program, channel) => pda(program, 'vault', addressBytes(channel));
/** The program-owned token account that collects every settlement fee until `withdraw_fees` sweeps it. */
export const feeVaultPda = (program, mint) => pda(program, 'fees', addressBytes(mint));
export const allowedMintPda = (program, mint) => pda(program, 'mint', addressBytes(mint));
export const providerPayoutPda = (program, provider) => pda(program, 'payout', addressBytes(provider));
export const tokenAccount = (owner, mint, tokenProgram = TOKEN) =>
  pda(ATA, addressBytes(owner), addressBytes(tokenProgram), addressBytes(mint));
export const programDataPda = (program) => pda(UPGRADE_LOADER, addressBytes(program));
export const trustPda = (program, provider) => pda(program, 'trust', addressBytes(provider));
export const statsPda = (program, provider) => pda(program, 'stats', addressBytes(provider));
export const labelPda = (program, name) => pda(program, 'label', textBytes(parseLabelName(name), LABEL_NAME_LENGTH));

export async function detectTokenProgram(rpc, mint) {
  const { value } = await rpc.getAccountInfo(address(mint), { commitment: 'finalized', encoding: 'base64' })
    .send({ abortSignal: AbortSignal.timeout(6_000) });
  if (!value || (value.owner !== TOKEN && value.owner !== TOKEN_2022)) {
    throw new Error(`Mint ${mint} is not owned by SPL Token or Token-2022`);
  }
  return value.owner;
}

export async function fetchPayoutOwner(program, provider) {
  const record = await fetchOwned(program, 'providerPayout', await providerPayoutPda(program.address, provider), true);
  return record?.payoutOwner && record.payoutOwner !== SYSTEM ? record.payoutOwner : provider;
}

export function memoInstruction(text, signers = []) {
  const raw = Buffer.from(String(text), 'utf8');
  if (raw.length === 0 || raw.length > 566) throw new Error('Memo must be 1..=566 UTF-8 bytes');
  return {
    programAddress: address(MEMO_PROGRAM),
    accounts: signers.map((signer) => ({ address: address(signer), role: AccountRole.READONLY_SIGNER })),
    data: raw,
  };
}

export function chainGenesisBytes(chainGenesis) {
  const raw = typeof chainGenesis === 'string'
    ? Buffer.from(addressBytes(chainGenesis))
    : Buffer.from(chainGenesis);
  if (raw.length !== 32 || raw.every((byte) => byte === 0)) {
    throw new Error('Invalid chain genesis hash');
  }
  return raw;
}

export function voucherMessage(chainGenesis, program, channel, channelId, cumulative) {
  const genesis = chainGenesisBytes(chainGenesis);
  const incarnation = Buffer.from(channelId);
  if (incarnation.length !== 32) throw new Error('Invalid channel ID');
  return Buffer.concat([
    Buffer.from('INFERENCE_CHANNEL_V2'), genesis, addressBytes(program), addressBytes(channel),
    incarnation, u64(cumulative),
  ]);
}

export function readVoucher(value) {
  if (!exactFields(value, ['cumulativeUnits', 'signature']) || typeof value.signature !== 'string') {
    throw new Error('Invalid voucher fields');
  }
  const cumulative = units(value.cumulativeUnits, 'Voucher cumulative amount');
  const signature = Buffer.from(value.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== value.signature) {
    throw new Error('Invalid voucher signature format');
  }
  return { cumulative, signature };
}

export async function signVoucher(wallet, chainGenesis, program, channel, state, cumulative) {
  if (state.buyer !== wallet.address || cumulative <= state.settled || cumulative > state.deposit) {
    throw new Error('Voucher requires the channel buyer and an amount within the open balance');
  }
  const message = voucherMessage(chainGenesis, program, channel, state.channelId, cumulative);
  const signature = await signBytes(wallet.keyPair.privateKey, message);
  return { cumulativeUnits: cumulative.toString(), signature: Buffer.from(signature).toString('base64') };
}

export function verifyVoucher(chainGenesis, program, channel, state, cumulative, signature) {
  const message = voucherMessage(chainGenesis, program, channel, state.channelId, cumulative);
  return getPublicKeyFromAddress(state.buyer).then((key) => verifySignature(key, signature, message));
}

export function voucherInstruction(chainGenesis, program, channel, state, cumulative, signature) {
  const message = voucherMessage(chainGenesis, program, channel, state.channelId, cumulative);
  const header = Buffer.alloc(16);
  header[0] = 1;
  [48, 65535, 16, 65535, 112, message.length, 65535].forEach((field, index) => {
    header.writeUInt16LE(field, index * 2 + 2);
  });
  return {
    programAddress: ED25519,
    accounts: [],
    data: Buffer.concat([header, addressBytes(state.buyer), signature, message]),
  };
}

export function checkAdmission(config, record, manifest, now) {
  if (config.paused || config.verifierEpoch === 0n || record.banned || record.provider !== manifest.provider ||
    record.verifierEpoch !== config.verifierEpoch || record.expiresAt <= now ||
    !manifest.hash.equals(Buffer.from(record.manifestHash))) {
    throw new Error('Provider is unavailable or the admitted manifest differs');
  }
  if (manifest.privacy?.tier === 'zde' &&
    (!manifest.admissionHash || !manifest.admissionHash.equals(Buffer.from(record.evidenceHash)))) {
    throw new Error('Provider requires a current ZDE policy admission');
  }
  if (manifest.privacy?.tier === 'attested-e2ee' && manifest.privacy.backend === 'proximus' &&
    (!manifest.admissionHash || !manifest.admissionHash.equals(Buffer.from(record.evidenceHash)))) {
    throw new Error('Provider requires a current Proximus TEE admission');
  }
}

export function checkChannel(config, record, state, manifest, now) {
  checkAdmission(config, record, manifest, now);
  if (state.provider !== manifest.provider || !manifest.hash.equals(Buffer.from(state.manifestHash)) ||
    state.expiresAt <= now + REDEMPTION_BUFFER) {
    throw new Error('Channel terms differ or the channel is too close to expiry');
  }
}

const commitment = 'finalized';

function decodeOwned(program, name, raw) {
  if (raw.owner !== program.address || raw.executable) {
    throw new Error('Expected an account owned by the marketplace program');
  }
  return program.coder.accounts.decode(name, Buffer.from(raw.data[0], 'base64'));
}

export async function fetchOwned(program, name, key, nullable = false) {
  const { value } = await program.provider.rpc.getAccountInfo(key, { commitment, encoding: 'base64' })
    .send({ abortSignal: AbortSignal.timeout(6_000) });
  if (value) return decodeOwned(program, name, value);
  if (nullable) return null;
  throw new Error(`Missing marketplace account ${key}`);
}

export async function fetchPaidContext(program, channel, manifest, expectedChainGenesis = null) {
  const [config, governance, record] = await Promise.all([
    configPda(program.address), governancePda(program.address), providerPda(program.address, manifest.provider),
  ]);
  const { value } = await program.provider.rpc
    .getMultipleAccounts([config, governance, record, channel], { commitment, encoding: 'base64' })
    .send({ abortSignal: AbortSignal.timeout(6_000) });
  const [decodedConfig, decodedGovernance, decodedRecord, decodedChannel] =
    ['config', 'governanceQueue', 'provider', 'channel'].map((name, index) => {
      const raw = value[index];
      if (!raw) throw new Error('Missing marketplace account');
      return decodeOwned(program, name, raw);
    });
  const onChainGenesis = Buffer.from(decodedGovernance.chainGenesis ?? []);
  if (onChainGenesis.length !== 32 || onChainGenesis.every((byte) => byte === 0)) {
    throw new Error('On-chain GovernanceQueue.chain_genesis is unset');
  }
  if (expectedChainGenesis !== null && !onChainGenesis.equals(chainGenesisBytes(expectedChainGenesis))) {
    throw new Error('On-chain GovernanceQueue.chain_genesis does not match cluster genesis hash');
  }
  return [decodedConfig, decodedRecord, decodedChannel, decodedGovernance];
}

const LABEL_NAME_LENGTH = 16;
const LABEL_MEANING_LENGTH = 64;
const MAX_LABEL_SECONDS = 400n * 24n * 60n * 60n;
const textBytes = (text, length) => Buffer.concat([Buffer.from(text), Buffer.alloc(length - text.length)]);

/** The program's name grammar: 2 to 16 characters of a-z and 0-9. */
export function parseLabelName(text) {
  if (typeof text !== 'string' || !/^[a-z0-9]{2,16}$/.test(text)) {
    throw new Error(`Invalid label name ${JSON.stringify(String(text).slice(0, 32))}: use 2 to 16 characters from a-z and 0-9`);
  }
  return text;
}

/** A comma-separated list of label names. Empty, duplicate and malformed entries are errors, never skipped. */
export function parseLabelPolicy(text) {
  if (typeof text !== 'string') throw new Error('Label requirement must be a comma-separated list of label names');
  const names = text.split(',').map(parseLabelName);
  if (new Set(names).size !== names.length) throw new Error('Label requirement names a label twice');
  return Object.freeze(names);
}

/**
 * Whether `labels` (the array `fetchTrust` returns) satisfy every name in `required` at `now`
 * (unix seconds). A label is met when a grant of that name is current, as `is_current_grant`
 * decides. Otherwise the reason is `voided`, `lapsed` or `no-curator`, in that order of precedence,
 * and `not-granted` when no slot ever held the label. A live-epoch grant is reported in preference
 * to a stale voided one of the same label.
 */
export function checkLabels(labels, required, now) {
  const time = BigInt(now);
  const unmet = [];
  for (const label of required) {
    const grants = labels.filter(({ name }) => name === label);
    const reasons = grants.map((grant) => {
      if (grant.voided) return 'voided';
      if (time >= BigInt(grant.expiresAt)) return 'lapsed';
      return grant.current ? null : 'no-curator';
    });
    if (grants.length && reasons.includes(null)) continue;
    unmet.push({ label, reason: reasons.find((reason) => reason !== 'voided') ?? reasons[0] ?? 'not-granted' });
  }
  return unmet.length ? { ok: false, unmet } : { ok: true };
}

export function resolveLabels(vocabulary, names) {
  return names.map((name) => {
    const entry = vocabulary.find((item) => item.name === name);
    if (!entry) throw new Error(`Label ${name} is not defined on this marketplace`);
    return { name, id: entry.id };
  });
}

export function policyVerdict(trust, names, now) {
  const result = checkLabels(trust.labels, names, now);
  return { required: names, met: result.ok, unmet: result.ok ? [] : result.unmet };
}

/** Printable ASCII only, stopping at the first zero byte. Chain text is untrusted for display. */
export function printable(bytes) {
  let text = '';
  for (const byte of bytes) {
    if (byte === 0) break;
    if (byte >= 0x20 && byte <= 0x7e) text += String.fromCharCode(byte);
  }
  return text;
}

export function isoTime(seconds) {
  const value = BigInt(seconds);
  if (value === 0n || value > 8_640_000_000_000n || value < -8_640_000_000_000n) return null;
  return new Date(Number(value) * 1000).toISOString().replace('.000Z', 'Z');
}

/** A UTC calendar date as 00:00:00Z, in unix seconds. */
export function parseExpiryDate(text) {
  const match = typeof text === 'string' ? /^(\d{4})-(\d{2})-(\d{2})$/.exec(text) : null;
  const time = match && Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (!match || new Date(time).toISOString().slice(0, 10) !== text) {
    throw new Error('Expiry must be a UTC date written YYYY-MM-DD');
  }
  return BigInt(time / 1000);
}

export async function hashFile(path) {
  const hash = createHash('sha256');
  try {
    for await (const chunk of createReadStream(path)) hash.update(chunk);
  } catch {
    throw new Error('Cannot read the evidence file');
  }
  return hash.digest();
}

export const sameHash = (stored, computed) =>
  /^[a-f0-9]{64}$/.test(stored) && stored === Buffer.from(computed).toString('hex');

const hex = (bytes) => Buffer.from(bytes).toString('hex');

function printableText(value, length, label) {
  const bytes = Buffer.from(value ?? '', 'utf8');
  if (bytes.length > length || bytes.some((byte) => byte < 0x20 || byte > 0x7e)) {
    throw new Error(`${label} must be at most ${length} printable ASCII characters`);
  }
  return Buffer.concat([bytes, Buffer.alloc(length - bytes.length)]);
}

const decodeLabelDef = ({ data }) => ({
  id: data.id, name: printable(data.name), meaning: printable(data.meaning),
});

const readOptions = () => ({ commitment, abortSignal: AbortSignal.timeout(8_000) });

export async function fetchVocabulary(program) {
  const rows = await program.account.labelDef.all([], readOptions());
  return rows.map(decodeLabelDef).sort((a, b) => a.id - b.id);
}

/** Turns decoded `Config`, vocabulary and `ProviderTrust` (or null) into the buyer-facing facts. */
export function readTrust(config, vocabulary, trust, now) {
  const curatorAppointed = config.curator !== SYSTEM;
  if (!trust) return { labels: [], info: null, curatorAppointed };
  const names = new Map(vocabulary.map(({ id, name }) => [id, name]));
  const time = BigInt(now);
  const labels = trust.grants.filter((grant) => grant.expiresAt !== 0n).map((grant) => {
    const voided = grant.epoch !== config.curatorEpoch;
    const lapsed = time >= grant.expiresAt;
    return {
      name: names.get(grant.label) ?? `unknown-${grant.label}`,
      id: grant.label,
      expiresAt: grant.expiresAt,
      current: curatorAppointed && !voided && !lapsed,
      lapsed,
      voided,
      evidenceHash: hex(grant.evidenceHash),
      grantedAt: grant.grantedAt,
      grantedBy: grant.grantedBy,
    };
  });
  const info = trust.infoSetAt === 0n ? null : {
    operator: printable(trust.info.operator),
    jurisdiction: printable(trust.info.jurisdiction),
    website: printable(trust.info.website),
    note: printable(trust.info.note),
    setAt: trust.infoSetAt,
    setBy: trust.infoSetBy,
  };
  return { labels, info, curatorAppointed };
}

export async function fetchTrust(program, provider, context = {}) {
  const [config, vocabulary, trust] = await Promise.all([
    context.config ?? configPda(program.address).then((key) => fetchOwned(program, 'config', key)),
    context.vocabulary ?? fetchVocabulary(program),
    trustPda(program.address, provider).then((key) => fetchOwned(program, 'providerTrust', key, true)),
  ]);
  if (trust && trust.provider !== provider) throw new Error('Trust record belongs to another provider');
  return readTrust(config, vocabulary, trust, context.now ?? unixNow());
}

export const readStats = (stats) => ({
  feeUnits: stats?.feeUnits ?? 0n,
  feeBearingUnits: stats?.feeBearingUnits ?? 0n,
  firstFeeAt: stats?.firstFeeAt ?? 0n,
  banCount: stats?.banCount ?? 0,
  lastBanAt: stats?.lastBanAt ?? 0n,
});

export async function fetchStats(program, provider) {
  return readStats(await fetchOwned(program, 'providerStats', await statsPda(program.address, provider), true));
}

export const statedView = ({ labels, info, curatorAppointed }) => ({
  source: 'curator',
  curatorAppointed,
  labels: labels.map((label) => ({
    name: label.name,
    expiresAt: isoTime(label.expiresAt),
    current: label.current,
    lapsed: label.lapsed,
    voided: label.voided,
    evidenceHash: label.evidenceHash,
    grantedAt: isoTime(label.grantedAt),
    grantedBy: label.grantedBy,
  })),
  info: info && { ...info, setAt: isoTime(info.setAt) },
});

export const countedView = (stats) => ({
  source: 'program',
  feesPaid: stats.feeUnits.toString(),
  feeBearingSettled: stats.feeBearingUnits.toString(),
  firstFeeAt: isoTime(stats.firstFeeAt),
  bans: stats.banCount,
  lastBanAt: isoTime(stats.lastBanAt),
});

/** Admission without a manifest: the manifest hash is the one check a listing cannot make. */
export const isAvailable = (config, record, now) =>
  !config.paused && !record.banned && record.verifierEpoch === config.verifierEpoch && record.expiresAt > now;

export async function listProviders(program, { requireLabels = [], minFees, maxBans } = {}, now = unixNow()) {
  const config = await fetchOwned(program, 'config', await configPda(program.address), true);
  if (!config) return [];
  const [vocabulary, providers, trusts, stats] = await Promise.all([
    fetchVocabulary(program),
    program.account.provider.all([], readOptions()),
    program.account.providerTrust.all([], readOptions()),
    program.account.providerStats.all([], readOptions()),
  ]);
  resolveLabels(vocabulary, requireLabels);
  const trustOf = new Map(trusts.map(({ data }) => [data.provider, data]));
  const statsOf = new Map(stats.map(({ data }) => [data.provider, data]));
  return providers.map(({ data: record }) => {
    const trust = readTrust(config, vocabulary, trustOf.get(record.provider) ?? null, now);
    const counted = readStats(statsOf.get(record.provider));
    return { record, trust, counted };
  }).filter(({ trust, counted }) =>
    checkLabels(trust.labels, requireLabels, now).ok &&
    (minFees === undefined || counted.feeUnits >= BigInt(minFees)) &&
    (maxBans === undefined || counted.banCount <= Number(maxBans)))
    .map(({ record, trust, counted }) => ({
      provider: record.provider,
      available: isAvailable(config, record, BigInt(now)),
      banned: record.banned,
      stated: statedView(trust),
      counted: countedView(counted),
    })).sort((a, b) => (a.provider < b.provider ? -1 : a.provider > b.provider ? 1 : 0));
}

const HISTORY_ACTIONS = { setLabel: 'set-label', clearLabel: 'clear-label', setProviderInfo: 'set-provider-info' };

/** Reads the signatures that load a provider's trust record, then each successful transaction. */
export async function fetchLabelHistory(program, provider, limit = 1000) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new Error('History limit must be 1 to 1000');
  const { rpc } = program.provider;
  const trust = await trustPda(program.address, provider);
  const signatures = await rpc.getSignaturesForAddress(trust, { limit, commitment })
    .send({ abortSignal: AbortSignal.timeout(12_000) });
  const times = signatures.map(({ blockTime }) => blockTime).filter((time) => time !== null).map(BigInt);
  const successful = signatures.filter(({ err }) => err === null);
  const fetched = [];
  for (let start = 0; start < successful.length; start += 8) {
    fetched.push(...await Promise.all(successful.slice(start, start + 8).map(({ signature }) =>
      rpc.getTransaction(signature, { encoding: 'json', maxSupportedTransactionVersion: 0, commitment })
        .send({ abortSignal: AbortSignal.timeout(12_000) }))));
  }
  return {
    trust, limit, signatures: signatures.length, successful: successful.length,
    oldestBlockTime: times.length ? times.reduce((a, b) => (b < a ? b : a)) : null,
    transactions: fetched.filter(Boolean), unavailable: fetched.filter((item) => !item).length,
  };
}

/**
 * Decodes this program's `set_label`, `clear_label` and `set_provider_info` instructions that
 * target `trustAddress`, from instruction data (top level and CPI), in successful transactions only.
 * `transactions` are `getTransaction` results (`json` encoding) as the RPC returns them, newest first.
 * Events come back oldest first.
 */
export function decodeLabelHistory(program, trustAddress, transactions, vocabulary = []) {
  const names = new Map(vocabulary.map(({ id, name }) => [id, name]));
  const events = [];
  for (const tx of [...transactions].reverse()) {
    if (!tx?.meta || tx.meta.err !== null) continue;
    const { message, signatures: [signature] } = tx.transaction;
    const keys = [
      ...message.accountKeys,
      ...(tx.meta.loadedAddresses?.writable ?? []), ...(tx.meta.loadedAddresses?.readonly ?? []),
    ];
    const inner = new Map((tx.meta.innerInstructions ?? []).map(({ index, instructions }) => [index, instructions]));
    message.instructions.forEach((top, index) => {
      const calls = [[top, false], ...(inner.get(index) ?? []).map((call) => [call, true])];
      for (const [call, cpi] of calls) {
        if (keys[call.programIdIndex] !== program.address) continue;
        const decoded = program.coder.instruction.decode(call.data, 'base58');
        const action = HISTORY_ACTIONS[decoded?.name];
        if (!action) continue;
        const slots = program.idl.instructions.find(({ name }) => name === decoded.name).accounts;
        const account = (name) => keys[call.accounts[slots.findIndex((slot) => slot.name === name)]];
        if (account('providerTrust') !== trustAddress) continue;
        const { data } = decoded;
        events.push({
          time: tx.blockTime == null ? null : isoTime(tx.blockTime),
          slot: BigInt(tx.slot),
          signature,
          signer: account('curator'),
          action,
          cpi,
          label: data.label === undefined ? null : names.get(data.label) ?? null,
          labelId: data.label ?? null,
          expiresAt: data.expiresAt === undefined ? null : isoTime(data.expiresAt),
          evidenceHash: data.evidenceHash === undefined ? null : hex(data.evidenceHash),
          info: data.operator === undefined ? null : {
            operator: printable(data.operator), jurisdiction: printable(data.jurisdiction),
            website: printable(data.website), note: printable(data.note),
          },
        });
      }
    });
  }
  return events.sort((a, b) => (a.slot < b.slot ? -1 : a.slot > b.slot ? 1 : 0));
}

export const buildInstruction = (program, method, args, accounts) =>
  program.methods[method](...args).accountsStrict(accounts).instruction();

export async function initializeInstruction(program, { upgradeAuthority, admin, treasury, guardian, verifier, feeBps, mint, chainGenesis, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'initialize', [admin, treasury, guardian, verifier, feeBps, Array.from(chainGenesisBytes(chainGenesis))], {
    config: await configPda(program.address),
    governance: await governancePda(program.address),
    upgradeAuthority,
    programData: await programDataPda(program.address),
    mint,
    feeVault: await feeVaultPda(program.address, mint),
    tokenProgram,
    systemProgram: SYSTEM,
  });
}

export async function registerMintInstruction(program, { authority, payer = authority, mint, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'registerMint', [], {
    config: await configPda(program.address),
    authority,
    payer,
    mint,
    allowedMint: await allowedMintPda(program.address, mint),
    feeVault: await feeVaultPda(program.address, mint),
    instructions: INSTRUCTIONS,
    tokenProgram,
    systemProgram: SYSTEM,
  });
}

export async function setMintEnabledInstruction(program, { authority, mint, enabled }) {
  return buildInstruction(program, 'setMintEnabled', [enabled], {
    config: await configPda(program.address),
    authority,
    allowedMint: await allowedMintPda(program.address, mint),
    instructions: INSTRUCTIONS,
  });
}

export async function setChainGenesisInstruction(program, { authority, chainGenesis }) {
  return buildInstruction(program, 'setChainGenesis', [Array.from(chainGenesisBytes(chainGenesis))], {
    config: await configPda(program.address),
    governance: await governancePda(program.address),
    authority,
    instructions: INSTRUCTIONS,
  });
}

export async function setPausedInstruction(program, { authority, paused }) {
  return buildInstruction(program, 'setPaused', [paused], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

export async function setFeeInstruction(program, { authority, feeBps }) {
  return buildInstruction(program, 'setFee', [feeBps], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

export async function setVerifierInstruction(program, { authority, verifier }) {
  return buildInstruction(program, 'setVerifier', [verifier], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

export async function setCuratorInstruction(program, { authority, curator, voidGrants }) {
  return buildInstruction(program, 'setCurator', [curator, voidGrants], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

export async function setGuardianInstruction(program, { authority, guardian }) {
  return buildInstruction(program, 'setGuardian', [guardian], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

/** Schedules a treasury change after a 24h timelock; the zero address (`SYSTEM`) cancels. */
export async function proposeTreasuryInstruction(program, { authority, treasury }) {
  return buildInstruction(program, 'proposeTreasury', [treasury], {
    config: await configPda(program.address), governance: await governancePda(program.address),
    authority, instructions: INSTRUCTIONS,
  });
}

export async function applyTreasuryInstruction(program, { authority }) {
  return buildInstruction(program, 'applyTreasury', [], {
    config: await configPda(program.address), governance: await governancePda(program.address),
    authority, instructions: INSTRUCTIONS,
  });
}

/** Schedules an admin handover after a 48h timelock (7d accept window); `SYSTEM` cancels. */
export async function proposeAdminInstruction(program, { authority, admin }) {
  return buildInstruction(program, 'proposeAdmin', [admin], {
    config: await configPda(program.address), governance: await governancePda(program.address),
    authority, instructions: INSTRUCTIONS,
  });
}

export async function acceptAdminInstruction(program, { authority }) {
  return buildInstruction(program, 'acceptAdmin', [], {
    config: await configPda(program.address), governance: await governancePda(program.address),
    authority, instructions: INSTRUCTIONS,
  });
}

export async function setCircuitBreakerInstruction(program, { authority, maxChannelDeposit, windowInflowCap, windowDurationSecs }) {
  return buildInstruction(program, 'setCircuitBreaker', [maxChannelDeposit, windowInflowCap, windowDurationSecs], {
    config: await configPda(program.address), authority, instructions: INSTRUCTIONS,
  });
}

/** Anyone may sweep any initialized fee vault. The treasury's token account must exist when it lands. */
export async function withdrawFeesInstruction(program, { mint, treasury, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'withdrawFees', [], {
    config: await configPda(program.address), mint, feeVault: await feeVaultPda(program.address, mint),
    treasuryTokens: await tokenAccount(treasury, mint, tokenProgram), tokenProgram,
  });
}

export async function defineLabelInstruction(program, { admin, payer = admin, name, meaning }) {
  parseLabelName(name);
  if (!meaning) throw new Error('A label needs a meaning');
  return buildInstruction(program, 'defineLabel', [
    Array.from(textBytes(name, LABEL_NAME_LENGTH)),
    Array.from(printableText(meaning, LABEL_MEANING_LENGTH, 'Meaning')),
  ], {
    config: await configPda(program.address), admin, payer, labelDef: await labelPda(program.address, name),
    instructions: INSTRUCTIONS, systemProgram: SYSTEM,
  });
}

export async function setLabelInstruction(program, { curator, payer = curator, provider, label, expiresAt, evidenceHash }) {
  return buildInstruction(program, 'setLabel', [label, expiresAt, Array.from(evidenceHash)], {
    config: await configPda(program.address), curator, payer,
    providerRecord: await providerPda(program.address, provider),
    providerTrust: await trustPda(program.address, provider),
    instructions: INSTRUCTIONS, systemProgram: SYSTEM,
  });
}

export async function clearLabelInstruction(program, { curator, provider, label }) {
  return buildInstruction(program, 'clearLabel', [label], {
    config: await configPda(program.address), curator, providerTrust: await trustPda(program.address, provider),
    instructions: INSTRUCTIONS,
  });
}

export async function setProviderInfoInstruction(program, { curator, payer = curator, provider, operator, jurisdiction, website, note }) {
  if (!/^([A-Z]{2})?$/.test(jurisdiction ?? '')) throw new Error('Jurisdiction must be two capital letters');
  if (website && !website.startsWith('https://')) throw new Error('Website must start with https://');
  return buildInstruction(program, 'setProviderInfo', [
    Array.from(printableText(operator, 64, 'Operator')),
    Array.from(textBytes(jurisdiction ?? '', 2)),
    Array.from(printableText(website, 96, 'Website')),
    Array.from(printableText(note, 160, 'Note')),
  ], {
    config: await configPda(program.address), curator, payer,
    providerRecord: await providerPda(program.address, provider),
    providerTrust: await trustPda(program.address, provider),
    instructions: INSTRUCTIONS, systemProgram: SYSTEM,
  });
}

export async function requireLabelInstruction(program, { provider, label }) {
  return buildInstruction(program, 'requireLabel', [label], {
    config: await configPda(program.address), providerRecord: await providerPda(program.address, provider),
    providerTrust: await trustPda(program.address, provider),
  });
}

export async function registerProviderInstruction(program, { provider, manifestHash }) {
  return buildInstruction(program, 'registerProvider', [Array.from(manifestHash)], {
    provider, providerRecord: await providerPda(program.address, provider), systemProgram: SYSTEM,
    providerStats: await statsPda(program.address, provider),
  });
}

export async function setProviderBannedInstruction(program, { authority, provider, banned }) {
  return buildInstruction(program, 'setProviderBanned', [banned], {
    config: await configPda(program.address), authority,
    providerRecord: await providerPda(program.address, provider),
    providerStats: await statsPda(program.address, provider),
    instructions: INSTRUCTIONS,
  });
}

export async function setProviderPayoutInstruction(program, { provider, payoutOwner }) {
  return buildInstruction(program, 'setProviderPayout', [payoutOwner], {
    config: await configPda(program.address),
    provider,
    providerRecord: await providerPda(program.address, provider),
    providerPayout: await providerPayoutPda(program.address, provider),
    systemProgram: SYSTEM,
  });
}

export async function topUpChannelInstruction(program, { buyer, channel, state, additionalDeposit, newExpiresAt, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'topUpChannel', [additionalDeposit, newExpiresAt], {
    config: await configPda(program.address),
    buyer,
    providerRecord: await providerPda(program.address, state.provider),
    channel,
    mint: state.mint,
    buyerTokens: await tokenAccount(buyer, state.mint, tokenProgram),
    channelVault: await vaultPda(program.address, channel),
    tokenProgram,
    allowedMint: await allowedMintPda(program.address, state.mint),
  });
}

export async function settleInstruction(program, { channel, state, cumulative, payoutOwner = state.provider, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'settle', [cumulative], {
    channel, mint: state.mint, channelVault: await vaultPda(program.address, channel),
    providerTokens: await tokenAccount(payoutOwner, state.mint, tokenProgram),
    feeVault: await feeVaultPda(program.address, state.mint),
    instructions: INSTRUCTIONS, tokenProgram, providerStats: await statsPda(program.address, state.provider),
    governance: await governancePda(program.address),
    providerPayout: await providerPayoutPda(program.address, state.provider),
  });
}

export async function closeChannelInstruction(program, { channel, state, cumulative, payoutOwner = state.provider, tokenProgram = TOKEN }) {
  return buildInstruction(program, 'closeChannel', [cumulative], {
    channel,
    buyer: state.buyer,
    provider: state.provider,
    mint: state.mint,
    channelVault: await vaultPda(program.address, channel),
    buyerTokens: await tokenAccount(state.buyer, state.mint, tokenProgram),
    providerTokens: await tokenAccount(payoutOwner, state.mint, tokenProgram),
    feeVault: await feeVaultPda(program.address, state.mint),
    tokenProgram,
    providerStats: await statsPda(program.address, state.provider),
    providerPayout: await providerPayoutPda(program.address, state.provider),
  });
}

/** Decodes a BPF Loader v3 ProgramData account header: `{ slot, upgradeAuthority, immutable }`. */
export function decodeProgramData(raw) {
  if (!raw || raw.owner !== UPGRADE_LOADER) {
    throw new Error('Expected a BPFLoaderUpgradeable ProgramData account');
  }
  const bytes = Buffer.from(raw.data[0], 'base64');
  if (bytes.length < 13 || bytes.readUInt32LE(0) !== 3) {
    throw new Error('Invalid ProgramData header');
  }
  const slot = bytes.readBigUInt64LE(4);
  const hasAuthority = bytes[12];
  if (hasAuthority === 0) {
    return { slot, upgradeAuthority: null, immutable: true };
  }
  if (hasAuthority !== 1 || bytes.length < 45) {
    throw new Error('Malformed ProgramData upgrade authority');
  }
  const upgradeAuthority = getAddressDecoder().decode(bytes.subarray(13, 45));
  return { slot, upgradeAuthority, immutable: false };
}

/** Audits onchain governance & upgradeability state against SDLC §3.2.1, §5.1, §5.2, and §5.3. */
export function auditGovernanceState({ programData, config, governance, expected = {} }) {
  const issues = [];
  const upgradeAuthority = programData.upgradeAuthority;
  const upgradeIsOffCurve = upgradeAuthority === null ? true : isOffCurveAddress(upgradeAuthority);
  const adminIsOffCurve = isOffCurveAddress(config.admin);
  const guardianIsOffCurve = isOffCurveAddress(config.guardian);
  const curatorAppointed = config.curator !== SYSTEM;
  const curatorIsOffCurve = !curatorAppointed || isOffCurveAddress(config.curator);
  const treasuryIsOffCurve = isOffCurveAddress(config.treasury);

  if (!programData.immutable && !upgradeIsOffCurve) {
    issues.push('Program upgrade authority is an on-curve EOA (SDLC §5.1 requires multisig PDA or immutable)');
  }
  if (!adminIsOffCurve) issues.push('Config.admin is not an off-curve PDA (SDLC §3.2.1)');
  if (!guardianIsOffCurve) issues.push('Config.guardian is not an off-curve PDA (SDLC §3.2.1)');
  if (!curatorIsOffCurve) issues.push('Config.curator is not an off-curve PDA (SDLC §3.2.1)');
  if (!programData.immutable && upgradeAuthority === config.admin) {
    issues.push('Program upgrade authority equals Config.admin (keep Tier 0 upgrade multisig separate from Tier 1 admin)');
  }
  const checks = [
    ['upgradeAuthority', upgradeAuthority, expected.upgradeAuthority],
    ['admin', config.admin, expected.admin],
    ['guardian', config.guardian, expected.guardian],
    ['treasury', config.treasury, expected.treasury],
    ['verifier', config.verifier, expected.verifier],
    ['curator', config.curator, expected.curator],
  ];
  for (const [label, actual, want] of checks) {
    if (want !== undefined && actual !== want) {
      issues.push(`Expected ${label}=${want}, found ${actual}`);
    }
  }
  const govGenesisBytes = governance?.chainGenesis ? Buffer.from(governance.chainGenesis) : null;
  const govGenesisZero = govGenesisBytes ? govGenesisBytes.every((b) => b === 0) : false;
  if (govGenesisBytes && (govGenesisBytes.length !== 32 || govGenesisZero)) {
    issues.push('GovernanceQueue.chain_genesis is unset (all zeros)');
  }
  const govGenesisAddress = govGenesisBytes && govGenesisBytes.length === 32 && !govGenesisZero
    ? getAddressDecoder().decode(govGenesisBytes)
    : null;
  return {
    ok: issues.length === 0,
    issues,
    programData: {
      slot: programData.slot,
      immutable: programData.immutable,
      upgradeAuthority,
      upgradeIsOffCurve,
    },
    config: {
      version: config.version,
      admin: config.admin,
      adminIsOffCurve,
      guardian: config.guardian,
      guardianIsOffCurve,
      verifier: config.verifier,
      verifierEpoch: config.verifierEpoch,
      curator: curatorAppointed ? config.curator : null,
      curatorIsOffCurve,
      curatorEpoch: config.curatorEpoch,
      treasury: config.treasury,
      treasuryIsOffCurve,
      paused: config.paused,
      feeBps: config.feeBps,
      pendingFeeBps: config.pendingFeeBps,
      feeActivatesAt: isoTime(config.feeActivatesAt),
      maxChannelDeposit: config.maxChannelDeposit,
      windowInflowCap: config.windowInflowCap,
      windowDurationSecs: config.windowDurationSecs,
    },
    governance: governance ? {
      version: governance.version,
      chainGenesis: govGenesisAddress,
      pendingAdmin: governance.pendingAdmin === SYSTEM ? null : governance.pendingAdmin,
      adminActivatesAt: isoTime(governance.adminActivatesAt),
      adminExpiresAt: isoTime(governance.adminExpiresAt),
      pendingTreasury: governance.pendingTreasury === SYSTEM ? null : governance.pendingTreasury,
      treasuryActivatesAt: isoTime(governance.treasuryActivatesAt),
    } : null,
  };
}

/** Formats instructions into a Squads v4 Transaction Builder / offline review payload. */
export function exportInstructionsForMultisig(instructions, { authority, feePayer, summary, network }) {
  return {
    format: 'untethered-multisig-v1',
    note: 'Paste each instruction (or base64 data + account list) into the Squads v4 Transaction Builder for the target Vault PDA.',
    network,
    authority,
    feePayer,
    summary,
    instructions: instructions.map((ix) => ({
      programId: ix.programAddress,
      accounts: ix.accounts.map(({ address: pubkey, role }) => ({
        pubkey,
        isSigner: role === 2 || role === 3,
        isWritable: role === 1 || role === 3,
      })),
      dataBase64: Buffer.from(ix.data).toString('base64'),
      dataHex: Buffer.from(ix.data).toString('hex'),
    })),
  };
}

export const checkLabelWindow = (expiresAt, now) => {
  if (expiresAt <= now || expiresAt - now > MAX_LABEL_SECONDS) {
    throw new Error('Expiry must be in the future and within 400 days');
  }
};

export const unixNow = () => BigInt(Math.floor(Date.now() / 1000));
