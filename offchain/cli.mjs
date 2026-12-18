import { AnchorProvider, Program } from '@anchor-lang/core';
import { getCreateAssociatedTokenIdempotentInstruction } from '@solana-program/token';
import {
  address, appendTransactionMessageInstructions, createKeyPairSignerFromBytes, createNoopSigner,
  compileTransaction, createTransactionMessage, getBase64EncodedWireTransaction, signTransaction,
  setTransactionMessageFeePayer, setTransactionMessageLifetimeUsingBlockhash,
} from '@solana/kit';
import { generatePqKey, loadPqSigner, requirePqVouchers } from './pq-voucher.mjs';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { stdin, stderr, stdout } from 'node:process';
import {
  DEVNET_USDC, MAINNET_USDC, SYSTEM, TOKEN, acceptAdminInstruction, allowedMintPda,
  applyTreasuryInstruction, auditGovernanceState, buildInstruction, buyerPda, channelPda,
  checkAdmission, checkChannel, checkLabelWindow, clearLabelInstruction, closeChannelInstruction,
  configPda, countedView, decodeLabelHistory, decodeProgramData, defineLabelInstruction,
  detectTokenProgram, exportInstructionsForMultisig, feeVaultPda, fetchLabelHistory, fetchOwned,
  fetchPaidContext, fetchPayoutOwner, fetchStats, fetchTrust, fetchVocabulary, governancePda,
  hashFile, initializeInstruction, isoTime, isRestManifest, listProviders, loadManifest,
  memoInstruction, parseExpiryDate, parseLabelName, parseLabelPolicy, policyVerdict,
  programDataPda, proposeAdminInstruction, proposeTreasuryInstruction, providerPda, readVoucher,
  registerMintInstruction, registerProviderInstruction, requireLabelInstruction, resolveLabels,
  sameHash, setChainGenesisInstruction, setCircuitBreakerInstruction, setCuratorInstruction,
  setFeeInstruction, setGuardianInstruction, setLabelInstruction, setMintEnabledInstruction,
  setPausedInstruction, setProviderBannedInstruction, setProviderInfoInstruction,
  setProviderPayoutInstruction, setVerifierInstruction, settleInstruction, signVoucher, statedView,
  tokenAccount, topUpChannelInstruction, units, unixNow, vaultPda, verifyVoucher,
  voucherInstruction, withdrawFeesInstruction,
} from './marketplace.mjs';

const DEFAULT_IDL = fileURLToPath(new URL('../target/idl/inference_marketplace.json', import.meta.url));
const TEE = fileURLToPath(new URL('./tee.py', import.meta.url));
const options = Object.fromEntries([
  'manifest', 'provider', 'channel', 'amount', 'ttl', 'fee-bps', 'wallet',
  'treasury', 'guardian', 'verifier', 'mint', 'db', 'port', 'network', 'trusted-pcr0', 'trusted-pcr3',
  'trusted-policy-hash', 'trusted-release-digest', 'trusted-measurement', 'trusted-image-digest',
  'trusted-manifest-sha256', 'trusted-verifier-ed25519', 'proximus-receipt', 'proximus-workspace-id',
  'proximus-assignment-id', 'proximus-nonce', 'curator', 'name', 'meaning', 'label', 'expires', 'evidence-file',
  'operator', 'jurisdiction', 'website', 'note', 'file', 'require-labels', 'min-fees', 'max-bans', 'limit', 'admin',
  'voucher-json', 'voucher-file', 'authority', 'payer', 'max-deposit', 'window-cap', 'window-secs',
  'expected-upgrade-authority', 'expected-admin', 'expected-guardian', 'expected-treasury',
  'expected-verifier', 'expected-curator', 'to-shielded', 'ephemeral-wallet', 'ephemeral-out',
  'gas-lamports', 'gas-fee-payer-wallet', 'payments', 'audit-file', 'out',
  'payout', 'memo', 'enabled', 'provider-wallet',
].map((name) => [name, { type: 'string' }]));
options.send = { type: 'boolean' };
options.void = { type: 'boolean' };
options.disable = { type: 'boolean' };
options.cancel = { type: 'boolean' };
options['export-tx'] = { type: 'boolean' };
options.ephemeral = { type: 'boolean' };
options['fund-gas'] = { type: 'boolean' };

const usage = `Untethered Router
  list [--require-labels NAME,NAME] [--min-fees BASE_UNITS] [--max-bans COUNT]
  show --manifest FILE [--require-labels NAME,NAME]
  probe --manifest FILE
  verify-governance [--expected-upgrade-authority ADDR] [--expected-admin ADDR] [--expected-guardian ADDR] [--expected-treasury ADDR] [--expected-verifier ADDR] [--expected-curator ADDR]
  initialize --admin VAULT_PDA --treasury ADDRESS --guardian VAULT_PDA --verifier ADDRESS --fee-bps BPS [--mint ADDRESS]
  register | update-manifest --manifest FILE
  attest --manifest FILE --trusted-pcr0 HEX --trusted-pcr3 HEX [--ttl SECONDS]
  attest --manifest FILE --trusted-release-digest HEX [--ttl SECONDS]  (Tinfoil)
  attest --manifest FILE --trusted-measurement HEX --trusted-image-digest sha256:HEX --trusted-manifest-sha256 HEX --trusted-verifier-ed25519 HEX --proximus-receipt FILE --proximus-workspace-id UUID --proximus-assignment-id UUID --proximus-nonce HEX [--ttl SECONDS]  (Proximus TEE)
  admit-zde --manifest FILE --trusted-policy-hash HEX [--ttl SECONDS]
  ban | unban --provider ADDRESS [--authority VAULT_PDA --export-tx]
  pause | resume [--authority VAULT_PDA --export-tx]
  fee --fee-bps BPS [--authority VAULT_PDA --export-tx]
  set-verifier --verifier ADDRESS [--authority VAULT_PDA --export-tx]
  set-guardian --guardian VAULT_PDA [--authority VAULT_PDA --export-tx]
  propose-treasury --treasury ADDRESS | --cancel [--authority VAULT_PDA --export-tx]  (24h timelock)
  apply-treasury [--authority VAULT_PDA --export-tx]  (after 24h timelock)
  propose-admin --admin VAULT_PDA | --cancel [--authority VAULT_PDA --export-tx]  (48h timelock, 7d accept window)
  accept-admin [--authority VAULT_PDA --export-tx]  (upgrade authority does not move with it)
  set-chain-genesis [--authority VAULT_PDA --export-tx]  (write-once migration to pin cluster genesis hash)
  register-mint --mint ADDRESS [--authority VAULT_PDA --payer EXECUTOR --export-tx]  (allowlist 6-decimal USD SPL or Token-2022 mint)
  set-mint-enabled --mint ADDRESS --enabled true|false [--authority VAULT_PDA --export-tx]
  set-circuit-breaker --max-deposit UNITS --window-cap UNITS --window-secs SECONDS [--authority VAULT_PDA --export-tx]
  withdraw-fees [--mint ADDRESS]  (anyone; sweeps the fee vault to the treasury's token account)
  set-payout --payout ADDRESS  (provider: route settlements to an external wallet, e.g. cold vault or Lyber deposit address)
  top-up --channel ADDRESS [--amount BASE_UNITS] [--ttl SECONDS]  (buyer: roll deposit and/or extend deadline)
  close-channel --channel ADDRESS --amount BASE_UNITS --provider-wallet FILE  (cooperative early settle + refund)
  set-curator --curator VAULT_PDA [--void] | --disable [--authority VAULT_PDA --export-tx]
  define-label --name NAME --meaning TEXT [--authority VAULT_PDA --payer EXECUTOR --export-tx]
  labels
  label --provider ADDRESS --label NAME --expires YYYY-MM-DD --evidence-file FILE [--authority VAULT_PDA --payer EXECUTOR --export-tx]
  unlabel --provider ADDRESS --label NAME [--authority VAULT_PDA --export-tx]
  provider-info --provider ADDRESS [--operator TEXT] [--jurisdiction XX] [--website https://URL] [--note TEXT] [--authority VAULT_PDA --payer EXECUTOR --export-tx]
  label-history --provider ADDRESS [--limit COUNT]
  verify-evidence --provider ADDRESS --label NAME --file FILE
  pq-keygen --out FILE  (offline ML-DSA-87 private key and public channel salt)
  open --manifest FILE --amount BASE_UNITS [--ttl SECONDS] [--require-labels NAME,NAME]
  open-rings --manifest FILE --amount BASE_UNITS [--ttl SECONDS] [--require-labels NAME,NAME] [--ephemeral (--ephemeral-out FILE | --ephemeral-wallet FILE) [--fund-gas --gas-fee-payer-wallet RELAYER_FILE --gas-lamports N]] [--network devnet|mainnet]
  register-rings [--network devnet|mainnet]
  cashout-rings --amount BASE_UNITS [--to-shielded HEX_OR_ADDR] [--network devnet|mainnet]
  transfer-rings --to-shielded HEX_OR_ADDR --amount BASE_UNITS [--network devnet|mainnet]
  split-rings --payments JSON_OR_FILE [--network devnet|mainnet]
  settle-rings --channel ADDRESS (--db FILE | --voucher-json JSON | --voucher-file FILE) [--to-shielded HEX_OR_ADDR] [--network devnet|mainnet]
  reclaim-rings --channel ADDRESS --to-shielded HEX_OR_ADDR [--network devnet|mainnet]
  withdraw-fees-rings [--to-shielded HEX_OR_ADDR] [--network devnet|mainnet]
  rings-export-audit [--out FILE]  (exports read-only viewing/nullifier bundle; never includes spend key)
  rings-audit --audit-file FILE [--network devnet|mainnet]
  infer --manifest FILE --channel ADDRESS --amount CUMULATIVE_BASE_UNITS  (request text on stdin)
  serve --manifest FILE --db FILE [--port PORT]
  export-voucher --channel ADDRESS --db FILE
  settle --channel ADDRESS (--db FILE | --voucher-json JSON | --voucher-file FILE)
  reclaim --channel ADDRESS

Privileged global-config and curator instructions require CPI from an off-curve multisig Vault PDA (Squads v4).
Use --authority <VAULT_PDA> --export-tx to build Squads-ready instruction payloads without local private keys.
Chain mutations simulate by default. Add --send to submit from your wallet.
Set ANCHOR_WALLET or --wallet for signed operations and ANCHOR_PROVIDER_URL for RPC.`;

function json(value) {
  return JSON.stringify(value, (_, item) => typeof item === 'bigint' ? item.toString() : item);
}

function output(value) {
  stdout.write(json(value) + '\n');
}

function required(values, key) {
  if (!values[key]) throw new Error(`Missing --${key}`);
  return values[key];
}

async function makeProgram(values, walletRequired) {
  const path = values.wallet ?? process.env.ANCHOR_WALLET;
  if (walletRequired && !path) throw new Error('Set ANCHOR_WALLET or --wallet');
  const walletBytes = walletRequired ? JSON.parse(await readFile(path, 'utf8')) : null;
  if (walletBytes && (!Array.isArray(walletBytes) || walletBytes.length !== 64 ||
    walletBytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255))) {
    throw new Error('Invalid Solana keypair file');
  }
  const keyBytes = walletBytes ? Uint8Array.from(walletBytes) : null;
  if (walletBytes) walletBytes.fill(0);
  const wallet = keyBytes ? await createKeyPairSignerFromBytes(keyBytes) : createNoopSigner(SYSTEM);
  const idl = JSON.parse(await readFile(process.env.MARKETPLACE_IDL ?? DEFAULT_IDL, 'utf8'));
  const http = new URL(process.env.ANCHOR_PROVIDER_URL ?? 'http://127.0.0.1:8899');
  if (http.protocol !== 'http:' && http.protocol !== 'https:') throw new Error('Unsupported RPC protocol');
  if (http.protocol === 'http:' && !['127.0.0.1', '[::1]', 'localhost'].includes(http.hostname)) {
    throw new Error('Use HTTPS for a remote Solana RPC');
  }
  const ws = new URL(http);
  ws.protocol = http.protocol === 'https:' ? 'wss:' : 'ws:';
  if (http.port === '8899') ws.port = '8900';
  const provider = new AnchorProvider({ url: http.href, websocketUrl: process.env.ANCHOR_WS_URL ?? ws.href }, wallet, {
    commitment: 'confirmed', preflightCommitment: 'confirmed', transactionVersion: 0,
  });
  return { program: new Program(idl, provider), wallet, keyBytes };
}

async function getNetwork(program) {
  return program.provider.rpc.getGenesisHash().send({ abortSignal: AbortSignal.timeout(8_000) });
}

async function sendFinalized(rpc, walletOrSigners, transaction) {
  const signers = Array.isArray(walletOrSigners) ? walletOrSigners : [walletOrSigners];
  const signed = await signTransaction(signers.map((s) => s.keyPair), transaction);
  const signature = await rpc.sendTransaction(getBase64EncodedWireTransaction(signed), {
    encoding: 'base64', preflightCommitment: 'confirmed',
  }).send({ abortSignal: AbortSignal.timeout(12_000) });
  stderr.write(json({ submitted: signature }) + '\n');
  const deadline = Date.now() + 75_000;
  while (Date.now() < deadline) {
    const { value: [status] } = await rpc.getSignatureStatuses([signature])
      .send({ abortSignal: AbortSignal.timeout(8_000) });
    if (status?.err) throw new Error('Submitted transaction failed on Solana');
    if (status?.confirmationStatus === 'finalized') return signature;
    if (!status) {
      const height = await rpc.getBlockHeight({ commitment: 'confirmed' })
        .send({ abortSignal: AbortSignal.timeout(8_000) });
      if (height > transaction.lifetimeConstraint.lastValidBlockHeight) {
        throw new Error('Blockhash expired before the transaction landed');
      }
    }
    await delay(750);
  }
  throw new Error('Transaction was submitted but finalization timed out. Check the submitted signature before retrying.');
}

async function execute(program, values, summary, instructions, authorityOverride) {
  const { provider } = program;
  const { rpc, wallet } = provider;
  const network = await getNetwork(program);
  if (values['export-tx']) {
    if (values.send) throw new Error('Cannot combine --export-tx with --send');
    const feePayer = values.payer ? address(values.payer) : wallet.address;
    output(exportInstructionsForMultisig(instructions, {
      authority: authorityOverride ?? feePayer, feePayer, summary, network,
    }));
    return;
  }
  const message = appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 }));
  stderr.write(json({ ...summary, feePayer: wallet.address, network }) + '\n');
  const { value: lifetime } = await rpc.getLatestBlockhash({ commitment: 'confirmed' })
    .send({ abortSignal: AbortSignal.timeout(8_000) });
  const ready = setTransactionMessageLifetimeUsingBlockhash(
    lifetime, setTransactionMessageFeePayer(wallet.address, message),
  );
  const transaction = compileTransaction(ready);
  const simulation = await simulate(rpc, transaction);
  const signature = values.send ? await sendFinalized(rpc, wallet, transaction) : undefined;
  output({ simulated: true, unitsConsumed: simulation.unitsConsumed, signature });
}

async function simulate(rpc, transaction) {
  const { value } = await rpc.simulateTransaction(getBase64EncodedWireTransaction(transaction), {
    encoding: 'base64', sigVerify: false, commitment: 'confirmed',
  }).send({ abortSignal: AbortSignal.timeout(12_000) });
  if (value.err) throw new Error(`Transaction simulation failed: ${json(value.err)}`);
  return value;
}

async function runTee(manifest, network, program, channel, input) {
  const args = [
    TEE, '--host', manifest.host, '--port', String(manifest.port), '--network', network,
    '--program', program, '--provider', manifest.provider, '--channel', channel,
    '--pcr0', manifest.pcr0, '--pcr3', manifest.pcr3,
  ];
  if (input === undefined) args.push('--probe');
  return new Promise((resolve, reject) => {
    const child = spawn(process.env.PYTHON ?? 'python3', args, {
      stdio: ['pipe', 'pipe', 'ignore'], signal: AbortSignal.timeout(25_000),
    });
    let chunks = [];
    let length = 0;
    child.stdout.on('data', (chunk) => {
      length += chunk.length;
      if (length > 8_192) {
        chunks = [];
        child.kill();
      } else {
        chunks.push(chunk);
      }
    });
    child.on('error', () => reject(new Error('Attested provider is unavailable')));
    child.stdin.on('error', () => {});
    child.on('close', (code) => {
      if (code !== 0 || length > 8_192) return reject(new Error('Attested provider request failed'));
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid attested provider response'));
      }
    });
    child.stdin.end(input);
  });
}

async function probeManifest(terms, network, program) {
  if (!isRestManifest(terms)) return runTee(terms, network, program, SYSTEM);
  if (terms.privacy.tier !== 'attested-e2ee') throw new Error('A ZDE route uses policy admission');
  const { probeAttestedEndpoint, probeTinfoilEndpoint } = await import('@untethered-router/transport');
  if (terms.privacy.backend === 'tinfoil') {
    return probeTinfoilEndpoint({
      endpoint: terms.endpoint, network, program, manifestHash: terms.hash.toString('hex'),
      configRepo: terms.privacy.configRepo, releaseDigest: terms.privacy.releaseDigest,
    });
  }
  if (terms.privacy.backend === 'proximus') {
    throw new Error('Proximus TEE uses POST /v1/compute/assignments/{id}/attestation; pass --proximus-receipt to attest');
  }
  return probeAttestedEndpoint({
    endpoint: terms.endpoint, network, program, provider: terms.provider,
    manifestHash: terms.hash.toString('hex'),
    pcr0: terms.privacy.pcr0, pcr3: terms.privacy.pcr3,
    python: process.env.PYTHON,
  });
}

async function readPrompt() {
  const chunks = [];
  let total = 0;
  for await (const chunk of stdin) {
    total += chunk.length;
    if (total > 4096) throw new Error('Request exceeds 4096 UTF-8 bytes');
    chunks.push(chunk);
  }
  const prompt = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  if (!prompt.trim()) throw new Error('Supply request text on stdin');
  return prompt;
}

async function labelRequirement(program, values) {
  if (values['require-labels'] === undefined) return null;
  const names = parseLabelPolicy(values['require-labels']);
  const vocabulary = await fetchVocabulary(program);
  return { names, labels: resolveLabels(vocabulary, names), vocabulary };
}

async function requiredGuards(program, values, config, provider) {
  const requirement = await labelRequirement(program, values);
  if (!requirement) return [];
  const trust = await fetchTrust(program, provider, { config, vocabulary: requirement.vocabulary });
  const verdict = policyVerdict(trust, requirement.names, unixNow());
  if (!verdict.met) {
    const unmet = verdict.unmet.map(({ label, reason }) => `${label} (${reason})`).join(', ');
    throw new Error(`Provider does not hold the required labels: ${unmet}`);
  }
  return Promise.all(requirement.labels.map(({ id }) => requireLabelInstruction(program, { provider, label: id })));
}

async function buildOpen(program, wallet, values, manifest, config) {
  const providerRecord = await providerPda(program.address, manifest.provider);
  const record = await fetchOwned(program, 'provider', providerRecord);
  checkAdmission(config, record, manifest, unixNow());
  const guards = await requiredGuards(program, values, config, manifest.provider);
  const buyer = wallet.address;
  const buyerSequence = await buyerPda(program.address, buyer);
  const sequence = (await fetchOwned(program, 'buyerSequence', buyerSequence, true))?.next ?? 0n;
  const channel = await channelPda(program.address, buyer, sequence);
  const pq = await loadPqSigner(await getNetwork(program));
  const channelId = pq?.channelId ?? randomBytes(32);
  const deposit = units(required(values, 'amount'));
  const minimum = units(isRestManifest(manifest) ? manifest.minimumCharge : manifest.priceUnits);
  if (deposit < minimum) throw new Error('Deposit is below the required minimum');
  const ttl = units(values.ttl ?? '3600', 'Channel lifetime');
  if (ttl <= 60n || ttl > 604800n) throw new Error('Channel lifetime must be 61 to 604800 seconds');
  const expiresAt = unixNow() + ttl;
  const mint = values.mint ? address(values.mint) : config.mint;
  const tokenProgram = await detectTokenProgram(program.provider.rpc, mint);
  const buyerTokens = await tokenAccount(buyer, mint, tokenProgram);
  const feeBps = config.feeActivatesAt !== 0n && config.feeActivatesAt <= unixNow()
    ? config.pendingFeeBps : config.feeBps;
  const openArgs = [sequence, Array.from(channelId), deposit, expiresAt, feeBps, Array.from(manifest.hash)];
  const open = await buildInstruction(program, 'openChannel', openArgs, {
    config: await configPda(program.address), buyer, buyerSequence, providerRecord, channel,
    mint, buyerTokens, channelVault: await vaultPda(program.address, channel),
    tokenProgram, systemProgram: SYSTEM, allowedMint: await allowedMintPda(program.address, mint),
  });
  return { open, guards, channel, deposit, summary: {
    channel, provider: manifest.provider, mint, tokenProgram, deposit, expiresAt, feeBps,
    ...(pq && { pqChannelId: channelId.toString('hex') }),
    ...(values['require-labels'] !== undefined && { requireLabels: parseLabelPolicy(values['require-labels']) }),
    ...(isRestManifest(manifest) && {
      privacyTier: manifest.privacy.tier, prices: manifest.prices, minimumCharge: manifest.minimumCharge,
    }),
  } };
}

async function getOrCreateAta(wallet, owner, mint, tokenProgram = TOKEN) {
  return getCreateAssociatedTokenIdempotentInstruction({
    payer: wallet, ata: await tokenAccount(owner, mint, tokenProgram), owner, mint, tokenProgram,
  });
}

async function fetchSplTokenBalance(rpc, tokenAddr) {
  const { value } = await rpc.getAccountInfo(tokenAddr, { commitment: 'confirmed', encoding: 'base64' })
    .send({ abortSignal: AbortSignal.timeout(8_000) });
  if (!value) return 0n;
  const raw = Buffer.from(value.data[0], 'base64');
  if (raw.length < 72) throw new Error('Invalid SPL token account data');
  return raw.readBigUInt64LE(64);
}

async function loadKeypairFile(path, label = 'Solana') {
  const raw = JSON.parse(await readFile(path, 'utf8'));
  if (!Array.isArray(raw) || raw.length !== 64 || raw.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) {
    throw new Error(`Invalid ${label} keypair file`);
  }
  const bytes = Uint8Array.from(raw);
  raw.fill(0);
  const signer = await createKeyPairSignerFromBytes(bytes);
  return { signer, keyBytes: bytes };
}

async function loadOrCreateEphemeralWallet(values) {
  if (values['ephemeral-wallet'] && values['ephemeral-out']) {
    throw new Error('Use either --ephemeral-wallet or --ephemeral-out, not both');
  }
  if (values['ephemeral-wallet']) {
    const loaded = await loadKeypairFile(values['ephemeral-wallet'], 'ephemeral Solana');
    return { ...loaded, path: values['ephemeral-wallet'], created: false };
  }
  const outPath = required(values, 'ephemeral-out');
  const { generateKeyPairSync } = await import('node:crypto');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });
  const bytes = new Uint8Array(64);
  try {
    bytes.set(privDer.subarray(-32), 0);
    bytes.set(pubDer.subarray(-32), 32);
    await writeFile(outPath, JSON.stringify(Array.from(bytes)) + '\n', { mode: 0o600, flag: 'wx' });
  } finally {
    privDer.fill(0);
  }
  const signer = await createKeyPairSignerFromBytes(bytes);
  return { signer, keyBytes: bytes, path: outPath, created: true };
}

async function connectVerifiedRings(program, values, config) {
  const { connectRings } = await import('./rings.mjs');
  const network = values.network ?? 'devnet';
  const apiKey = process.env.HELIUS_API_KEY;
  if (!apiKey) throw new Error('Set HELIUS_API_KEY for Rings');
  const rings = await connectRings({ apiKey, network });
  if (config && config.mint !== rings.mint) throw new Error('Marketplace mint must match the Rings USDC mint');
  const genesisHash = await getNetwork(program);
  const rpcNetwork = await rings.client.solanaRpc.getGenesisHash().send({ abortSignal: AbortSignal.timeout(8_000) });
  if (genesisHash !== rpcNetwork) throw new Error('Marketplace and Rings must use the same Solana network');
  return { rings, genesisHash };
}

async function executeRings(command, program, values, wallet, keyBytes, config, opening, ephemeralCtx) {
  const {
    DEFAULT_EPHEMERAL_GAS_LAMPORTS,
    prepareRingsCashOut,
    prepareRingsFunding,
    prepareRingsGasWithdrawal,
    prepareRingsMultiTransfer,
    prepareRingsRegistration,
    prepareRingsTransfer,
  } = await import('./rings.mjs');
  const { ShieldedKeypair, SigningKey } = await import('@heliuslabs/spr');
  const { rings, genesisHash } = await connectVerifiedRings(program, values, config);
  const rpc = program.provider.rpc;
  const walletKeypair = await ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(keyBytes.subarray(0, 32)));
  let transaction;
  let amount;
  let gasSignature;
  let signers = [wallet];
  let summaryExtras = {};
  try {
    if (command === 'register-rings') {
      transaction = await prepareRingsRegistration({ rings, walletKeypair });
      if (!transaction) {
        output({ registered: true });
        return;
      }
    } else if (opening) {
      amount = opening.deposit;
      const isEphemeral = Boolean(ephemeralCtx);
      const buyerSigner = isEphemeral ? ephemeralCtx.signer : wallet;
      if (isEphemeral && values['fund-gas']) {
        const relayerPath = required(values, 'gas-fee-payer-wallet');
        const relayer = await loadKeypairFile(relayerPath, 'gas relayer');
        try {
          const lamports = values['gas-lamports'] !== undefined
            ? units(values['gas-lamports'], 'Gas lamports')
            : DEFAULT_EPHEMERAL_GAS_LAMPORTS;
          const gasTx = await prepareRingsGasWithdrawal({
            rings,
            walletKeypair,
            recipient: buyerSigner.address,
            lamports,
            feePayer: relayer.signer.address,
          });
          await simulate(rpc, gasTx);
          if (values.send) {
            gasSignature = await sendFinalized(rpc, relayer.signer, gasTx);
          }
          summaryExtras = {
            ephemeralBuyer: buyerSigner.address,
            ephemeralWallet: ephemeralCtx.path,
            gasRelayer: relayer.signer.address,
            gasLamports: lamports,
            gasSignature,
          };
        } finally {
          relayer.keyBytes.fill(0);
        }
      } else if (isEphemeral) {
        summaryExtras = { ephemeralBuyer: buyerSigner.address, ephemeralWallet: ephemeralCtx.path };
      }
      transaction = await prepareRingsFunding({
        rings, walletKeypair, buyer: buyerSigner.address, programAddress: program.address, amount,
        openChannel: opening.open, guards: opening.guards, ephemeral: isEphemeral,
      });
      // When ephemeral, walletKeypair authorizes inside the ZK proof so only the ephemeral buyer signs the tx.
      signers = isEphemeral ? [buyerSigner] : [wallet];
    } else if (command === 'transfer-rings') {
      amount = units(required(values, 'amount'));
      const recipient = required(values, 'to-shielded');
      transaction = await prepareRingsTransfer({ rings, walletKeypair, recipient, amount });
      summaryExtras = { recipient, amount };
    } else if (command === 'split-rings') {
      const rawSpec = required(values, 'payments');
      const jsonText = rawSpec.trim().startsWith('[') ? rawSpec : await readFile(rawSpec, 'utf8');
      const parsed = JSON.parse(jsonText);
      if (!Array.isArray(parsed)) throw new Error('--payments must be a JSON array of { recipient, amount }');
      const payments = parsed.map((p) => ({
        recipient: p.recipient,
        amount: units(String(p.amount), 'Split payment amount'),
      }));
      transaction = await prepareRingsMultiTransfer({ rings, walletKeypair, payments });
      amount = payments.reduce((sum, p) => sum + p.amount, 0n);
      summaryExtras = { recipients: payments.length, totalAmount: amount };
    } else {
      amount = units(required(values, 'amount'));
      transaction = await prepareRingsCashOut({
        rings, walletKeypair, amount, recipient: values['to-shielded'],
      });
      if (values['to-shielded']) summaryExtras = { recipient: values['to-shielded'] };
    }
  } finally {
    walletKeypair.destroy();
  }
  const simulation = await simulate(rpc, transaction);
  stderr.write(json({
    action: command, ...(opening?.summary ?? { mint: config.mint, amount }), ...summaryExtras,
    feePayer: signers[0].address, network: genesisHash,
  }) + '\n');
  const signature = values.send ? await sendFinalized(rpc, signers, transaction) : undefined;
  output({
    simulated: true,
    unitsConsumed: simulation.unitsConsumed,
    signature,
    ...(opening ? { channel: opening.channel } : {}),
    ...summaryExtras,
  });
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === 'help' || command === '--help') return stdout.write(usage + '\n');
  const { values } = parseArgs({ args, options });
  if (command === 'pq-keygen') return output(await generatePqKey(required(values, 'out')));
  const readOnly = [
    'list', 'show', 'probe', 'serve', 'labels', 'label-history', 'verify-evidence',
    'export-voucher', 'verify-governance', 'rings-audit',
  ].includes(command) || values['export-tx'] === true;
  const supported = new Set(['list', 'show', 'probe', 'verify-governance', 'initialize', 'register',
    'update-manifest', 'attest', 'admit-zde', 'ban', 'unban', 'pause', 'resume', 'fee', 'set-verifier',
    'set-guardian', 'propose-treasury', 'apply-treasury', 'propose-admin', 'accept-admin',
    'set-circuit-breaker', 'withdraw-fees', 'withdraw-fees-rings', 'set-curator', 'define-label', 'labels',
    'label', 'unlabel', 'provider-info', 'label-history', 'verify-evidence', 'open', 'open-rings',
    'register-rings', 'cashout-rings', 'transfer-rings', 'split-rings', 'rings-export-audit', 'rings-audit',
    'infer', 'serve', 'export-voucher', 'top-up', 'settle', 'settle-rings', 'reclaim', 'reclaim-rings']);
  if (!supported.has(command)) throw new Error('Unknown command. Run npm run market -- help');
  const { program, wallet, keyBytes } = await makeProgram(values, !readOnly);
  try {
    await run(command, values, program, wallet, keyBytes);
  } finally {
    keyBytes?.fill(0);
  }
}

async function run(command, values, program, wallet, keyBytes) {
  const configAddress = await configPda(program.address);
  const walletAddress = wallet.address;
  const effectiveAuthority = values.authority ? address(values.authority) : walletAddress;
  const effectivePayer = values.payer ? address(values.payer) : walletAddress;
  const submit = (ix, summary, prefix = [], auth = effectiveAuthority) =>
    execute(program, values, { action: command, ...summary }, [...prefix, ix], auth);
  const mutate = async (name, args, accounts, summary, prefix = []) => {
    await submit(await buildInstruction(program, name, args, accounts), summary, prefix);
  };
  const manifest = values.manifest ? await loadManifest(values.manifest) : undefined;
  const requireManifest = () => {
    if (!manifest) throw new Error('Missing --manifest');
    return manifest;
  };

  if (command === 'list') {
    const requireLabels = values['require-labels'] === undefined ? [] : parseLabelPolicy(values['require-labels']);
    output(await listProviders(program, {
      requireLabels,
      minFees: values['min-fees'] === undefined ? undefined : units(values['min-fees'], 'Minimum fees'),
      maxBans: values['max-bans'] === undefined ? undefined : units(values['max-bans'], 'Maximum bans'),
    }));
    return;
  }
  if (command === 'labels') {
    output(await fetchVocabulary(program));
    return;
  }
  if (command === 'label-history') {
    const provider = address(required(values, 'provider'));
    const limit = values.limit === undefined ? 1000 : Number(units(values.limit, 'History limit'));
    const history = await fetchLabelHistory(program, provider, limit);
    output({
      provider, trustAccount: history.trust, signaturesReturned: history.signatures,
      successfulTransactions: history.successful, transactionsUnavailable: history.unavailable,
      oldestSeen: history.oldestBlockTime === null ? null : isoTime(history.oldestBlockTime),
      mayBeTruncated: history.signatures >= limit,
      events: decodeLabelHistory(program, history.trust, history.transactions, await fetchVocabulary(program)),
    });
    return;
  }
  if (command === 'verify-evidence') {
    const provider = address(required(values, 'provider'));
    const name = parseLabelName(required(values, 'label'));
    const trust = await fetchTrust(program, provider);
    const verdict = policyVerdict(trust, [name], unixNow());
    const held = trust.labels.filter((label) => label.name === name);
    const stored = (held.find((label) => !label.voided) ?? held[0])?.evidenceHash ?? null;
    const fileHash = await hashFile(required(values, 'file'));
    const match = stored !== null && sameHash(stored, fileHash);
    output({
      provider, label: name, granted: verdict.met, reason: verdict.unmet[0]?.reason ?? null, match,
      storedHash: stored, fileHash: fileHash.toString('hex'),
    });
    if (!match || !verdict.met) process.exitCode = 1;
    return;
  }
  if (command === 'verify-governance') {
    const pdAddress = await programDataPda(program.address);
    const govAddress = await governancePda(program.address);
    const [{ value: rawPd }, config, governance] = await Promise.all([
      program.provider.rpc.getAccountInfo(pdAddress, { commitment: 'finalized', encoding: 'base64' })
        .send({ abortSignal: AbortSignal.timeout(8_000) }),
      fetchOwned(program, 'config', configAddress),
      fetchOwned(program, 'governanceQueue', govAddress, true),
    ]);
    const expected = {
      ...(values['expected-upgrade-authority'] !== undefined && {
        upgradeAuthority: values['expected-upgrade-authority'] === 'immutable' ? null : address(values['expected-upgrade-authority']),
      }),
      ...(values['expected-admin'] !== undefined && { admin: address(values['expected-admin']) }),
      ...(values['expected-guardian'] !== undefined && { guardian: address(values['expected-guardian']) }),
      ...(values['expected-treasury'] !== undefined && { treasury: address(values['expected-treasury']) }),
      ...(values['expected-verifier'] !== undefined && { verifier: address(values['expected-verifier']) }),
      ...(values['expected-curator'] !== undefined && { curator: address(values['expected-curator']) }),
    };
    const report = auditGovernanceState({ programData: decodeProgramData(rawPd), config, governance, expected });
    output({ program: program.address, programDataAccount: pdAddress, ...report });
    if (!report.ok) process.exitCode = 1;
    return;
  }
  if (command === 'rings-export-audit') {
    const { exportRingsAuditBundle } = await import('./rings.mjs');
    const { ShieldedKeypair, SigningKey, initializePoseidon } = await import('@heliuslabs/spr');
    await initializePoseidon();
    const walletKeypair = ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(keyBytes.subarray(0, 32)));
    let bundle;
    try {
      bundle = exportRingsAuditBundle(walletKeypair);
    } finally {
      walletKeypair.destroy();
    }
    if (values.out) {
      await writeFile(values.out, JSON.stringify(bundle, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      output({ exported: values.out, readOnly: true, solanaAddress: bundle.solanaAddress, shieldedAddressHex: bundle.shieldedAddressHex });
    } else {
      output(bundle);
    }
    return;
  }
  if (command === 'rings-audit') {
    const { inspectRingsAudit } = await import('./rings.mjs');
    const bundle = JSON.parse(await readFile(required(values, 'audit-file'), 'utf8'));
    const { rings } = await connectVerifiedRings(program, values, null);
    output(await inspectRingsAudit({ rings, bundle }));
    return;
  }
  if (command === 'initialize') {
    const network = await getNetwork(program);
    const knownMint = {
      EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG: DEVNET_USDC,
      '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d': MAINNET_USDC,
    }[network];
    const mint = address(values.mint ?? knownMint ?? required(values, 'mint'));
    if (knownMint && mint !== knownMint) throw new Error('Use the canonical USDC mint on this network');
    const admin = address(required(values, 'admin'));
    const treasury = address(required(values, 'treasury'));
    const guardian = address(required(values, 'guardian'));
    const verifier = address(required(values, 'verifier'));
    const feeBps = Number(units(required(values, 'fee-bps'), 'Fee'));
    if (feeBps > 1000) throw new Error('Maximum fee is 1,000 basis points');
    await submit(await initializeInstruction(program, {
      upgradeAuthority: walletAddress, admin, treasury, guardian, verifier, feeBps, mint, chainGenesis: network,
    }), { upgradeAuthority: walletAddress, admin, treasury, guardian, verifier, feeBps, mint, chainGenesis: network }, [], walletAddress);
    return;
  }

  if (command === 'register' || command === 'update-manifest') {
    const { provider, hash } = requireManifest();
    if (provider !== walletAddress) throw new Error('Manifest provider must match the signer');
    const summary = { provider, manifestHash: hash.toString('hex') };
    if (command === 'register') {
      await submit(await registerProviderInstruction(program, { provider, manifestHash: hash }), summary);
    } else {
      await mutate('setProviderManifest', [Array.from(hash)], {
        provider, providerRecord: await providerPda(program.address, provider),
      }, summary);
    }
    return;
  }

  const config = await fetchOwned(program, 'config', configAddress);
  if (command === 'show') {
    const terms = requireManifest();
    const record = await fetchOwned(program, 'provider', await providerPda(program.address, terms.provider));
    let available = true;
    try {
      checkAdmission(config, record, terms, unixNow());
    } catch {
      available = false;
    }
    const requirement = await labelRequirement(program, values);
    const trust = await fetchTrust(program, terms.provider, { config, vocabulary: requirement?.vocabulary });
    const counted = countedView(await fetchStats(program, terms.provider));
    const now = unixNow();
    const feeBps = config.feeActivatesAt !== 0n && config.feeActivatesAt <= now ? config.pendingFeeBps : config.feeBps;
    const { hash, admissionHash, ...view } = terms;
    output({
      ...view, hash: hash.toString('hex'), available, mint: config.mint, record,
      stated: statedView(trust),
      counted: feeBps === 0
        ? { ...counted, notice: 'Nothing is counted while the protocol fee is zero: channels opened now add no fees or fee-bearing volume.' }
        : counted,
      ...(requirement && { policy: policyVerdict(trust, requirement.names, now) }),
    });
    return;
  }
  if (command === 'probe') {
    const terms = requireManifest();
    const record = await fetchOwned(program, 'provider', await providerPda(program.address, terms.provider));
    checkAdmission(config, record, terms, unixNow());
    const evidence = await probeManifest(terms, await getNetwork(program), program.address);
    output({ provider: terms.provider, model: terms.model, evidence });
    return;
  }
  if (command === 'admit-zde' || command === 'attest') {
    const terms = requireManifest();
    if (walletAddress !== config.verifier) throw new Error('Use the configured verifier wallet');
    const recordAddress = await providerPda(program.address, terms.provider);
    const record = await fetchOwned(program, 'provider', recordAddress);
    if (!terms.hash.equals(Buffer.from(record.manifestHash))) throw new Error('Manifest does not match the provider record');
    const attestationTtl = values.ttl === undefined ? 900n : units(values.ttl, 'Attestation TTL');
    if (attestationTtl < 1n || attestationTtl > 86_400n) {
      throw new Error('Attestation TTL must be between 1 and 86400 seconds');
    }
    let approval;
    let expiresAt;
    if (command === 'admit-zde') {
      if (terms.privacy?.tier !== 'zde' || !terms.admissionHash) throw new Error('Use a version 3 ZDE manifest');
      if (terms.privacy.policyHash !== required(values, 'trusted-policy-hash').toLowerCase()) {
        throw new Error('Manifest differs from the independently approved retention policy');
      }
      approval = { privacyTier: 'zde', policyHash: terms.privacy.policyHash, admissionHash: terms.admissionHash.toString('hex') };
      expiresAt = unixNow() + attestationTtl;
    } else {
      const expected = terms.privacy ?? terms;
      if (expected.backend === 'proximus') {
        if (!terms.admissionHash) throw new Error('Use a version 3 Proximus TEE manifest');
        if (
          expected.measurement !== required(values, 'trusted-measurement').toLowerCase() ||
          expected.imageDigest !== required(values, 'trusted-image-digest').toLowerCase() ||
          expected.manifestSha256 !== required(values, 'trusted-manifest-sha256').toLowerCase() ||
          expected.verifierEd25519 !== required(values, 'trusted-verifier-ed25519').toLowerCase()
        ) {
          throw new Error('Provider differs from the independently approved Proximus TEE policy');
        }
        const { verifyProximusTeeReceipt } = await import('@untethered-router/protocol');
        const rawReceipt = JSON.parse(await readFile(required(values, 'proximus-receipt'), 'utf8'));
        const verified = verifyProximusTeeReceipt(
          rawReceipt,
          {
            workspace_id: required(values, 'proximus-workspace-id'),
            assignment_id: required(values, 'proximus-assignment-id'),
            hostname: new URL(terms.endpoint).hostname.toLowerCase(),
            cpu: expected.cpu,
            measurement: expected.measurement,
            image_digest: expected.imageDigest,
            manifest_sha256: expected.manifestSha256,
            tls_spki_sha256: expected.tlsSpkiSha256,
            verifier_ed25519: expected.verifierEd25519,
          },
          required(values, 'proximus-nonce').toLowerCase(),
        );
        approval = {
          privacyTier: 'attested-e2ee:proximus',
          admissionHash: terms.admissionHash.toString('hex'),
          cpuQuoteSha256: verified.cpuQuoteSha256,
          gpuEvidenceSha256: verified.gpuEvidenceSha256,
        };
        expiresAt = BigInt(Math.floor(verified.verifiedAtMs / 1000)) + attestationTtl;
      } else {
        if (expected.backend === 'tinfoil') {
          if (expected.releaseDigest !== required(values, 'trusted-release-digest').toLowerCase()) {
            throw new Error('Provider differs from the independently approved Tinfoil release');
          }
        } else if (expected.pcr0 !== required(values, 'trusted-pcr0').toLowerCase() ||
            expected.pcr3 !== required(values, 'trusted-pcr3').toLowerCase()) {
          throw new Error('Provider measurements differ from the independently approved PCRs');
        }
        const evidence = await probeManifest(terms, await getNetwork(program), program.address);
        if (!Number.isSafeInteger(evidence.timestampMs) || !/^[a-f0-9]{64}$/.test(evidence.evidenceHash)) {
          throw new Error('Invalid attestation evidence');
        }
        approval = { privacyTier: 'attested-e2ee', evidenceHash: evidence.evidenceHash };
        expiresAt = BigInt(Math.floor(evidence.timestampMs / 1000)) + attestationTtl;
      }
    }
    const proofHash = Buffer.from(approval.evidenceHash ?? approval.admissionHash, 'hex');
    await mutate('attestProvider', [Array.from(terms.hash), Array.from(proofHash), expiresAt], {
      config: configAddress, verifier: walletAddress, providerRecord: recordAddress,
    }, { provider: terms.provider, ...approval, expiresAt });
    return;
  }
  if (command === 'ban' || command === 'unban') {
    const provider = address(required(values, 'provider'));
    const authority = values.authority ? address(values.authority) : (command === 'ban' ? config.guardian : config.admin);
    await submit(await setProviderBannedInstruction(program, {
      authority, provider, banned: command === 'ban',
    }), { authority, provider }, [], authority);
    return;
  }
  if (command === 'set-curator') {
    const disabling = values.disable === true;
    if (disabling === (values.curator !== undefined) || (disabling && values.void)) {
      throw new Error('Use --curator ADDRESS [--void], or --disable on its own');
    }
    const curator = disabling ? SYSTEM : address(values.curator);
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin && !(disabling && authority === config.guardian)) {
      throw new Error(disabling ? 'Use the admin or guardian authority' : 'Use the admin authority');
    }
    if (!disabling && [config.admin, config.guardian, config.verifier].includes(curator)) {
      throw new Error('The curator must differ from the admin, guardian and verifier');
    }
    const voidGrants = values.void === true;
    await submit(await setCuratorInstruction(program, { authority, curator, voidGrants }),
      { authority, curator, voidGrants }, [], authority);
    return;
  }
  if (command === 'set-guardian') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const guardian = address(required(values, 'guardian'));
    if (guardian === SYSTEM || [config.admin, config.verifier, config.curator].includes(guardian)) {
      throw new Error('The guardian must differ from the admin, verifier and curator');
    }
    await submit(await setGuardianInstruction(program, { authority, guardian }), { authority, guardian }, [], authority);
    return;
  }
  if (command === 'propose-treasury') {
    const cancelling = values.cancel === true;
    if (cancelling === (values.treasury !== undefined)) throw new Error('Use --treasury ADDRESS, or --cancel on its own');
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const treasury = cancelling ? SYSTEM : address(values.treasury);
    if (!cancelling && (treasury === SYSTEM || treasury === program.address)) throw new Error('Invalid treasury address');
    await submit(await proposeTreasuryInstruction(program, { authority, treasury }),
      { authority, pendingTreasury: treasury, cancelling, timelockSeconds: cancelling ? 0 : 86_400 }, [], authority);
    return;
  }
  if (command === 'apply-treasury') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const governance = await fetchOwned(program, 'governanceQueue', await governancePda(program.address));
    if (governance.pendingTreasury === SYSTEM) throw new Error('No treasury proposal is pending');
    await submit(await applyTreasuryInstruction(program, { authority }),
      { authority, treasury: governance.pendingTreasury }, [], authority);
    return;
  }
  if (command === 'propose-admin') {
    const cancelling = values.cancel === true;
    if (cancelling === (values.admin !== undefined)) throw new Error('Use --admin ADDRESS, or --cancel on its own');
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const admin = cancelling ? SYSTEM : address(values.admin);
    if (!cancelling && (admin === SYSTEM || [config.guardian, config.verifier, config.curator].includes(admin))) {
      throw new Error('The admin must differ from the guardian, verifier and curator');
    }
    await submit(await proposeAdminInstruction(program, { authority, admin }),
      { authority, pendingAdmin: admin, cancelling, timelockSeconds: cancelling ? 0 : 172_800 }, [], authority);
    return;
  }
  if (command === 'accept-admin') {
    const governance = await fetchOwned(program, 'governanceQueue', await governancePda(program.address));
    if (governance.pendingAdmin === SYSTEM) throw new Error('No admin proposal is pending');
    const authority = values.authority ? address(values.authority) : governance.pendingAdmin;
    if (authority !== governance.pendingAdmin) throw new Error('Use the proposed admin authority');
    await submit(await acceptAdminInstruction(program, { authority }), {
      admin: authority, previous: config.admin,
      note: 'The program upgrade authority is a separate key and does not move with this',
    }, [], authority);
    return;
  }
  if (command === 'set-chain-genesis') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const chainGenesis = await getNetwork(program);
    await submit(await setChainGenesisInstruction(program, { authority, chainGenesis }),
      { authority, chainGenesis }, [], authority);
    return;
  }
  if (command === 'set-circuit-breaker') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin && authority !== config.guardian) {
      throw new Error('Use the admin or guardian authority');
    }
    const maxChannelDeposit = units(required(values, 'max-deposit'), 'Max channel deposit');
    const windowInflowCap = units(required(values, 'window-cap'), 'Window inflow cap');
    const windowDurationSecs = units(required(values, 'window-secs'), 'Window duration');
    await submit(await setCircuitBreakerInstruction(program, {
      authority, maxChannelDeposit, windowInflowCap, windowDurationSecs,
    }), { authority, maxChannelDeposit, windowInflowCap, windowDurationSecs }, [], authority);
    return;
  }
  if (command === 'register-mint') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    const mint = address(required(values, 'mint'));
    const tokenProgram = await detectTokenProgram(program.provider.rpc, mint);
    await submit(await registerMintInstruction(program, {
      authority, payer: effectivePayer, mint, tokenProgram,
    }), { authority, payer: effectivePayer, mint, tokenProgram }, [], authority);
    return;
  }
  if (command === 'set-mint-enabled') {
    const enabledRaw = required(values, 'enabled').toLowerCase();
    if (enabledRaw !== 'true' && enabledRaw !== 'false') {
      throw new Error('--enabled must be true or false');
    }
    const enabled = enabledRaw === 'true';
    const authority = values.authority
      ? address(values.authority)
      : (enabled ? config.admin : config.guardian);
    const mint = address(required(values, 'mint'));
    await submit(await setMintEnabledInstruction(program, { authority, mint, enabled }),
      { authority, mint, enabled }, [], authority);
    return;
  }
  if (command === 'set-payout') {
    const payoutOwner = address(required(values, 'payout'));
    await submit(await setProviderPayoutInstruction(program, { provider: walletAddress, payoutOwner }),
      { provider: walletAddress, payoutOwner });
    return;
  }
  if (command === 'withdraw-fees') {
    const { treasury } = config;
    const mint = values.mint ? address(values.mint) : config.mint;
    const tokenProgram = await detectTokenProgram(program.provider.rpc, mint);
    await submit(await withdrawFeesInstruction(program, { mint, treasury, tokenProgram }),
      { treasury, mint, tokenProgram, feeVault: await feeVaultPda(program.address, mint) },
      [await getOrCreateAta(wallet, treasury, mint, tokenProgram)]);
    return;
  }
  if (command === 'withdraw-fees-rings') {
    const { prepareRingsWithdrawFees } = await import('./rings.mjs');
    const { treasury, mint } = config;
    if (walletAddress !== treasury) throw new Error('Sign withdraw-fees-rings with the treasury wallet');
    const { rings, genesisHash } = await connectVerifiedRings(program, values, config);
    const feeVault = await feeVaultPda(program.address, mint);
    const feeBalance = await fetchSplTokenBalance(program.provider.rpc, feeVault);
    if (feeBalance === 0n) throw new Error('Fee vault is empty');
    const withdrawIx = await withdrawFeesInstruction(program, { mint, treasury });
    const recipient = values['to-shielded'] ?? treasury;
    const transaction = await prepareRingsWithdrawFees({
      rings, feePayer: walletAddress, treasury, recipient, programAddress: program.address,
      amount: feeBalance, withdrawFeesInstruction: withdrawIx,
      setupInstructions: [await getOrCreateAta(wallet, treasury, mint)],
    });
    const simulation = await simulate(program.provider.rpc, transaction);
    stderr.write(json({ action: command, treasury, mint, feeVault, amount: feeBalance, recipient, network: genesisHash }) + '\n');
    const signature = values.send ? await sendFinalized(program.provider.rpc, wallet, transaction) : undefined;
    output({ simulated: true, unitsConsumed: simulation.unitsConsumed, amount: feeBalance, signature });
    return;
  }
  if (command === 'define-label') {
    const authority = values.authority ? address(values.authority) : config.admin;
    if (authority !== config.admin) throw new Error('Use the admin authority');
    if (config.labelCount >= 16) throw new Error('The label vocabulary is full');
    const name = parseLabelName(required(values, 'name'));
    const meaning = required(values, 'meaning');
    await submit(await defineLabelInstruction(program, { admin: authority, payer: effectivePayer, name, meaning }),
      { authority, payer: effectivePayer, name, meaning }, [], authority);
    return;
  }
  if (command === 'label' || command === 'unlabel' || command === 'provider-info') {
    if (config.curator === SYSTEM) throw new Error('No curator is appointed');
    const authority = values.authority ? address(values.authority) : config.curator;
    if (authority !== config.curator) throw new Error('Use the configured curator authority');
    const provider = address(required(values, 'provider'));
    await fetchOwned(program, 'provider', await providerPda(program.address, provider));
    if (command === 'provider-info') {
      const fields = { operator: values.operator, jurisdiction: values.jurisdiction, website: values.website, note: values.note };
      if (Object.values(fields).every((field) => field === undefined)) throw new Error('Give at least one information field');
      await submit(await setProviderInfoInstruction(program, { curator: authority, payer: effectivePayer, provider, ...fields }),
        { authority, payer: effectivePayer, provider, ...fields }, [], authority);
      return;
    }
    const name = parseLabelName(required(values, 'label'));
    const vocabulary = await fetchVocabulary(program);
    const [{ id }] = resolveLabels(vocabulary, [name]);
    if (command === 'unlabel') {
      const trust = await fetchTrust(program, provider, { config, vocabulary });
      if (!trust.labels.some((label) => label.id === id && !label.voided)) throw new Error('Provider does not hold this label');
      await submit(await clearLabelInstruction(program, { curator: authority, provider, label: id }),
        { authority, provider, label: name }, [], authority);
      return;
    }
    const expiresAt = parseExpiryDate(required(values, 'expires'));
    checkLabelWindow(expiresAt, unixNow());
    const evidenceHash = await hashFile(required(values, 'evidence-file'));
    await submit(await setLabelInstruction(program, {
      curator: authority, payer: effectivePayer, provider, label: id, expiresAt, evidenceHash,
    }), { authority, payer: effectivePayer, provider, label: name, expiresAt: isoTime(expiresAt), evidenceHash: evidenceHash.toString('hex') }, [], authority);
    return;
  }
  if (command === 'pause' || command === 'resume' || command === 'fee' || command === 'set-verifier') {
    const authority = values.authority
      ? address(values.authority)
      : (command === 'pause' ? config.guardian : config.admin);
    if (command === 'pause' || command === 'resume') {
      const paused = command === 'pause';
      await submit(await setPausedInstruction(program, { authority, paused }), { authority, paused }, [], authority);
      return;
    }
    if (command === 'fee') {
      const feeBps = Number(units(required(values, 'fee-bps'), 'Fee'));
      if (feeBps > 1000) throw new Error('Maximum fee is 1,000 basis points');
      await submit(await setFeeInstruction(program, { authority, feeBps }), { authority, feeBps }, [], authority);
      return;
    }
    const verifier = address(required(values, 'verifier'));
    await submit(await setVerifierInstruction(program, { authority, verifier }), { authority, verifier }, [], authority);
    return;
  }
  if (['open', 'open-rings', 'register-rings', 'cashout-rings', 'transfer-rings', 'split-rings'].includes(command)) {
    let ephemeralCtx = null;
    try {
      if (command === 'open-rings' && values.ephemeral) {
        ephemeralCtx = await loadOrCreateEphemeralWallet(values);
      }
      const openWallet = ephemeralCtx ? ephemeralCtx.signer : wallet;
      const opening = command === 'open' || command === 'open-rings'
        ? await buildOpen(program, openWallet, values, requireManifest(), config) : null;
      if (command === 'open') {
        await execute(program, values, { action: command, ...opening.summary }, [...opening.guards, opening.open]);
      } else {
        await executeRings(command, program, values, wallet, keyBytes, config, opening, ephemeralCtx);
      }
    } finally {
      ephemeralCtx?.keyBytes?.fill(0);
    }
    return;
  }
  if (command === 'serve') {
    const terms = requireManifest();
    if (isRestManifest(terms)) throw new Error('Use the metered REST service for a version 3 manifest');
    const port = Number(units(values.port ?? '5001', 'Port'));
    if (port < 1 || port > 65535) throw new Error('Invalid authorizer port');
    const { authorize, openVoucherStore, serveAuthorizer } = await import('./authorizer.mjs');
    process.umask(0o077);
    const store = openVoucherStore(required(values, 'db'));
    const network = await getNetwork(program);
    const strict = requirePqVouchers();
    serveAuthorizer((value) => authorize(program, network, terms, store, value, strict))
      .listen(port, '127.0.0.1', () => stderr.write(`Voucher authorizer listening on 127.0.0.1:${port}\n`));
    return;
  }

  const channel = address(required(values, 'channel'));
  if (command === 'infer') {
    const terms = requireManifest();
    if (isRestManifest(terms)) throw new Error('Use the metered REST API and client for a version 3 manifest');
    const network = await getNetwork(program);
    const [current, record, state] = await fetchPaidContext(program, channel, terms, network);
    checkChannel(current, record, state, terms, unixNow());
    const cumulative = units(required(values, 'amount'));
    const price = units(terms.priceUnits);
    if (cumulative < state.settled + price) throw new Error('Cumulative amount cannot cover the next request');
    const voucher = await signVoucher(wallet, network, program.address, channel, state, cumulative);
    const pq = (await loadPqSigner(network))?.bind(program.address, channel, state);
    if (pq) Object.assign(voucher, {
      pqPublicKey: pq.pqPublicKey, pqSalt: pq.pqSalt, pqSignature: pq.signVoucher(cumulative),
    });
    const prompt = await readPrompt();
    const request = json({ prompt, voucher });
    if (Buffer.byteLength(request) > 32_768) throw new Error('Encoded request exceeds 32 KiB');
    output(await runTee(terms, network, program.address, channel, request));
    return;
  }

  const state = await fetchOwned(program, 'channel', channel);
  const { mint, buyer, provider } = state;
  const tokenProgram = await detectTokenProgram(program.provider.rpc, mint);
  const channelVault = await vaultPda(program.address, channel);
  if (command === 'top-up') {
    if (walletAddress !== buyer) throw new Error('Sign top-up with the channel buyer wallet');
    const additionalDeposit = values.amount !== undefined ? units(values.amount, 'Top-up amount') : 0n;
    const newExpiresAt = values.ttl !== undefined
      ? unixNow() + units(values.ttl, 'Channel lifetime')
      : state.expiresAt;
    if (additionalDeposit === 0n && newExpiresAt <= state.expiresAt) {
      throw new Error('Pass --amount and/or a longer --ttl');
    }
    await submit(await topUpChannelInstruction(program, {
      buyer, channel, state, additionalDeposit, newExpiresAt, tokenProgram,
    }), { channel, buyer, mint, tokenProgram, additionalDeposit, newExpiresAt });
    return;
  }
  if (command === 'close-channel') {
    if (walletAddress !== buyer) throw new Error('Sign close-channel with the channel buyer wallet');
    const cumulative = units(required(values, 'amount'), 'Cumulative amount');
    const providerCtx = await loadKeypairFile(required(values, 'provider-wallet'), 'provider');
    try {
      if (providerCtx.signer.address !== provider) {
        throw new Error('--provider-wallet does not match channel.provider');
      }
      const payoutOwner = await fetchPayoutOwner(program, provider);
      const closeIx = await closeChannelInstruction(program, {
        channel, state, cumulative, payoutOwner, tokenProgram,
      });
      const instructions = [
        await getOrCreateAta(wallet, buyer, mint, tokenProgram),
        await getOrCreateAta(wallet, payoutOwner, mint, tokenProgram),
        closeIx,
      ];
      const rpc = program.provider.rpc;
      const network = await getNetwork(program);
      stderr.write(json({ action: command, channel, buyer, provider, payoutOwner, mint, tokenProgram, cumulative, network }) + '\n');
      const { value: lifetime } = await rpc.getLatestBlockhash({ commitment: 'confirmed' })
        .send({ abortSignal: AbortSignal.timeout(8_000) });
      const ready = setTransactionMessageLifetimeUsingBlockhash(
        lifetime,
        setTransactionMessageFeePayer(wallet.address, appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 }))),
      );
      const transaction = compileTransaction(ready);
      const simulation = await simulate(rpc, transaction);
      const signature = values.send ? await sendFinalized(rpc, [wallet, providerCtx.signer], transaction) : undefined;
      output({ simulated: true, unitsConsumed: simulation.unitsConsumed, signature });
    } finally {
      providerCtx.keyBytes.fill(0);
    }
    return;
  }
  if (command === 'reclaim') {
    const buyerTokens = await tokenAccount(buyer, mint, tokenProgram);
    await mutate('reclaim', [], { channel, mint, channelVault, buyer, buyerTokens, tokenProgram },
      { channel, buyer, mint, tokenProgram }, [await getOrCreateAta(wallet, buyer, mint, tokenProgram)]);
    return;
  }
  if (command === 'reclaim-rings') {
    const { prepareRingsReclaim } = await import('./rings.mjs');
    if (walletAddress !== buyer) throw new Error('Sign reclaim-rings with the channel buyer wallet');
    const recipient = required(values, 'to-shielded');
    const { rings, genesisHash } = await connectVerifiedRings(program, values, config);
    const refundAmount = await fetchSplTokenBalance(program.provider.rpc, channelVault);
    if (refundAmount === 0n) throw new Error('Channel vault has no remaining USDC to shield; use plain reclaim');
    const buyerTokens = await tokenAccount(buyer, mint);
    const reclaimIx = await buildInstruction(program, 'reclaim', [], {
      channel, mint, channelVault, buyer, buyerTokens, tokenProgram: TOKEN,
    });
    const transaction = await prepareRingsReclaim({
      rings, feePayer: walletAddress, buyer, recipient, programAddress: program.address,
      refundAmount, reclaimInstruction: reclaimIx,
      setupInstructions: [await getOrCreateAta(wallet, buyer, mint)],
    });
    const simulation = await simulate(program.provider.rpc, transaction);
    stderr.write(json({ action: command, channel, buyer, mint, refundAmount, recipient, network: genesisHash }) + '\n');
    const signature = values.send ? await sendFinalized(program.provider.rpc, wallet, transaction) : undefined;
    output({ simulated: true, unitsConsumed: simulation.unitsConsumed, refundAmount, signature });
    return;
  }
  if (command === 'export-voucher') {
    const { openVoucherStore } = await import('./authorizer.mjs');
    const store = openVoucherStore(required(values, 'db'));
    let voucher;
    try {
      voucher = store.latest(await getNetwork(program), program.address, channel);
    } finally {
      store.close();
    }
    if (!voucher) throw new Error('No accepted voucher for this channel');
    output({ channel, cumulativeUnits: voucher.cumulativeUnits, signature: voucher.signature });
    return;
  }
  let voucher;
  if (values['voucher-json'] || values['voucher-file']) {
    const raw = values['voucher-file']
      ? await readFile(values['voucher-file'], 'utf8')
      : values['voucher-json'];
    const parsed = JSON.parse(raw);
    if (parsed.channel !== undefined && parsed.channel !== channel) {
      throw new Error('Voucher channel differs from --channel');
    }
    voucher = { cumulativeUnits: parsed.cumulativeUnits, signature: parsed.signature };
  } else {
    const { openVoucherStore } = await import('./authorizer.mjs');
    const store = openVoucherStore(required(values, 'db'));
    try {
      voucher = store.latest(await getNetwork(program), program.address, channel);
    } finally {
      store.close();
    }
  }
  if (!voucher) throw new Error('No accepted voucher for this channel');
  const { cumulative, signature } = readVoucher(voucher);
  const network = await getNetwork(program);
  if (!await verifyVoucher(network, program.address, channel, state, cumulative, signature)) throw new Error('Invalid voucher signature');
  const payoutOwner = await fetchPayoutOwner(program, provider);
  if (command === 'settle-rings') {
    const { prepareRingsSettle, settlementNetProviderAmount } = await import('./rings.mjs');
    if (walletAddress !== provider) throw new Error('Sign settle-rings with the provider wallet');
    if (payoutOwner !== provider) throw new Error('settle-rings requires payoutOwner == provider');
    const { rings, genesisHash } = await connectVerifiedRings(program, values, config);
    const { provider: netProviderAmount, fee } = settlementNetProviderAmount(state.settled, cumulative, state.feeBps);
    if (netProviderAmount === 0n) throw new Error('Net provider payout is zero; use plain settle');
    const recipient = values['to-shielded'] ?? provider;
    const settleIx = await settleInstruction(program, { channel, state, cumulative, payoutOwner, tokenProgram });
    const vIx = voucherInstruction(network, program.address, channel, state, cumulative, signature);
    const transaction = await prepareRingsSettle({
      rings, feePayer: walletAddress, provider, recipient, programAddress: program.address,
      cumulative, netProviderAmount, voucherInstruction: vIx, settleInstruction: settleIx,
      setupInstructions: [await getOrCreateAta(wallet, payoutOwner, mint, tokenProgram)],
    });
    const simulation = await simulate(program.provider.rpc, transaction);
    stderr.write(json({
      action: command, channel, provider, payoutOwner, mint, cumulative, netProviderAmount, fee, recipient, network: genesisHash,
    }) + '\n');
    const txSig = values.send ? await sendFinalized(program.provider.rpc, wallet, transaction) : undefined;
    output({ simulated: true, unitsConsumed: simulation.unitsConsumed, netProviderAmount, fee, signature: txSig });
    return;
  }
  const settleInstructions = [
    await getOrCreateAta(wallet, payoutOwner, mint, tokenProgram),
    voucherInstruction(network, program.address, channel, state, cumulative, signature),
    await settleInstruction(program, { channel, state, cumulative, payoutOwner, tokenProgram }),
    ...(values.memo ? [memoInstruction(values.memo, [walletAddress])] : []),
  ];
  await execute(program, values, {
    action: command, channel, provider, payoutOwner, mint, tokenProgram, cumulative,
    ...(values.memo ? { memo: values.memo } : {}),
  }, settleInstructions);
}

main().catch((error) => {
  let message = String(error.message || 'Marketplace request failed');
  for (const secret of [process.env.HELIUS_API_KEY, process.env.ANCHOR_PROVIDER_URL, process.env.ANCHOR_WS_URL]) {
    if (!secret) continue;
    const trimmed = secret.trim();
    for (const variant of new Set([secret, trimmed, encodeURIComponent(trimmed)])) {
      if (variant) message = message.replaceAll(variant, '[redacted]');
    }
  }
  stderr.write(message + '\n');
  process.exitCode = 1;
});
