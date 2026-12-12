// Uses the freshly built IDL and router. Only the chain and inference model are simulated.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setDefaultCACertificates } from 'node:tls';
import { AnchorProvider, Program } from '@anchor-lang/core';
import { createNoopSigner, getBase58Decoder } from '@solana/kit';
import { Effect } from 'effect';
import { createRouterFetch } from '@untethered-router/client';
import { decodeManifest, hashManifest, zdeAdmissionHash } from '@untethered-router/protocol';
import { routerTlsOptions, routerFetch } from '@untethered-router/transport';
import { createSolanaPayments, loadBuyer } from '../apps/api/dist/chain.js';
import { createHttpService } from '../apps/api/dist/http.js';
import { connectPaymentService, createPaymentHandler } from '../apps/api/dist/payment-http.js';
import { createProviderService } from '../apps/api/dist/service.js';
import { generatePqKey, loadPqSigner } from '../offchain/pq-voucher.mjs';
import { openVoucherStore } from '../offchain/authorizer.mjs';

async function listen(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  return server.address().port;
}

const idl = 'target/idl/inference_marketplace.json';
const base58 = bytes => getBase58Decoder().decode(bytes);
const genesis = randomBytes(32);
const network = base58(genesis);
const channel = base58(randomBytes(32));

async function mockChain(t, manifest, buyer, channelId) {
  const program = new Program(JSON.parse(readFileSync(idl)), new AnchorProvider('http://127.0.0.1', createNoopSigner(buyer)));
  const data = { provider: manifest.provider, buyer, chainGenesis: [...genesis], channelId: [...channelId],
    verifierEpoch: 1n, deposit: 1000n, expiresAt: BigInt(Math.floor(Date.now() / 1000) + 3600),
    manifestHash: [...hashManifest(manifest)], evidenceHash: [...zdeAdmissionHash(manifest)] };
  const accounts = [];
  for (const name of ['config', 'governanceQueue', 'provider', 'channel']) {
    const fields = program.idl.types.find(t => t.name === name).type.fields;
    const values = Object.fromEntries(fields.map(({ name, type }) => [name, data[name] ??
      (type.array ? Array(type.array[1]).fill(0) : type === 'pubkey' ? buyer : type === 'bool' ? false : 0)]));
    const encoded = await program.coder.accounts.encode(name, values);
    accounts.push({ owner: program.address, executable: false, lamports: 1, rentEpoch: 0, data: [Buffer.from(encoded).toString('base64'), 'base64'] });
  }
  const port = await listen(t, createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const { id, method, params } = JSON.parse(body);
    const result = method === 'getGenesisHash' ? network :
      { context: { slot: 1 }, value: params[0].length === 4 ? accounts : [] };
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
  }));
  return 'http://127.0.0.1:' + port;
}

async function paymentServer(t, runtime, options, token) {
  if (runtime === 'Node') {
    const authorizer = await Effect.runPromise(createSolanaPayments(options));
    return listen(t, createHttpService(createPaymentHandler(authorizer, token)));
  }
  return rustService(t, 'payments', 'ROUTER_PAYMENT_PORT', {
    ROUTER_MANIFEST_JSON: JSON.stringify(options.manifest), ROUTER_VOUCHER_DB: options.database,
    ANCHOR_PROVIDER_URL: options.rpcUrl, ROUTER_PAYMENT_TOKEN: token,
  });
}

async function rustService(t, command, portName, env) {
  const placeholder = createServer();
  placeholder.listen(0, "127.0.0.1");
  await once(placeholder, "listening");
  const port = placeholder.address().port;
  placeholder.close();
  await once(placeholder, 'close');
  const child = spawn('target/debug/untethered-router', [command], {
    stdio: ['ignore', 'pipe', 'inherit'],
    env: { ...env, ROUTER_REQUIRE_PQ_VOUCHERS: 'true', MARKETPLACE_IDL: idl, [portName]: String(port) },
  });
  t.after(() => child.kill());
  const [line] = await Promise.race([once(child.stdout, 'data'), once(child, 'exit')]);
  assert.match(String(line), /ready on/);
  return port;
}

for (const [client, payments] of [['Node', 'Node'], ['Node', 'Rust'], ['Rust', 'Node'], ['Rust', 'Rust']]) {
  test('strict two-phase ' + client + ' buyer through ' + payments + ' payments',
    { timeout: 20000 }, t => paidCall(t, client, payments));
}

async function paidCall(t, clientType, runtime) {
  const dir = mkdtempSync(join(tmpdir(), 'middle-pq-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pem = join(dir, 'buyer.pem');
  const { pqSalt } = await generatePqKey(pem);
  Object.assign(process.env, { ROUTER_TLS_REQUIRE_PQ: 'true', ROUTER_REQUIRE_PQ_VOUCHERS: 'true',
    ROUTER_PQ_VOUCHER_KEY: pem, ROUTER_PQ_VOUCHER_SALT: pqSalt });
  const { channelId } = await loadPqSigner(network);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const keypair = join(dir, 'buyer.json');
  writeFileSync(keypair, JSON.stringify([...privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32), ...raw]), { mode: 0o600 });
  const key = join(dir, 'tls.key');
  const cert = execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-keyout', key, '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'pipe' });
  setDefaultCACertificates([cert.toString()]);
  const tls = { key: readFileSync(key), cert, ...routerTlsOptions() };
  const classical = await listen(t, createHttpService(() => Effect.succeed(new Response('unexpected')), { ...tls, ecdhCurve: 'P-384' }));
  await assert.rejects(routerFetch('https://127.0.0.1:' + classical));
  let service;
  const port = await listen(t, createHttpService(req => service(req), tls));
  const manifest = decodeManifest({
    version: 3, endpoint: 'https://127.0.0.1:' + port, provider: base58(randomBytes(32)), model: 'local-chat',
    prices: { input: '1000000', output: '2000000', cacheRead: '400000', cacheWrite: '500000' },
    minimumCharge: '5', privacy: { tier: 'zde', policyHash: '12'.repeat(32) },
  });
  const rpcUrl = await mockChain(t, manifest, base58(raw), channelId);
  const database = join(dir, 'journal.sqlite');
  const token = randomBytes(32).toString('hex');
  const payments = await paymentServer(t, runtime, { rpcUrl, manifest, database, idl }, token);
  const remote = connectPaymentService('http://127.0.0.1:' + payments, token);
  const amounts = [];
  service = createProviderService({
    manifest,
    payments: { commit(i, amount, v) {
      return Effect.gen(function* () {
        const stripped = { ...i };
        delete stripped.pqSignature;
        delete stripped.pqPublicKey;
        delete stripped.pqSalt;
        for (const [intent, voucher] of [
          [stripped, { cumulativeUnits: v.cumulativeUnits, signature: v.signature }],
          [i, { ...v, pqSignature: i.pqSignature }],
          [i, { ...v, signature: i.signature }],
        ]) {
          const result = yield* Effect.exit(remote.commit(intent, amount, voucher));
          assert.equal(result._tag, 'Failure');
        }
        yield* remote.commit(i, amount, v);
        amounts.push(amount);
      });
    } },
    model: { infer: () => Effect.succeed({ content: [{ type: 'text', text: 'Answered' }], stopReason: 'end_turn',
      usage: { input: 3, output: 2, cacheRead: 2, cacheWrite: 0 } }) },
  });
  const buyer = await Effect.runPromise(loadBuyer({ rpcUrl, manifest, channel, keypair, idl }));
  const request = { method: 'POST', body: JSON.stringify({
    model: manifest.model, max_tokens: 9, messages: [{ role: 'user', content: 'synthetic' }],
  }) };
  let response;
  if (clientType === 'Rust') {
    const ca = join(dir, 'ca.pem');
    writeFileSync(ca, cert);
    const bridgePort = await rustService(t, 'bridge', 'ROUTER_BRIDGE_PORT', {
      ROUTER_MANIFEST_JSON: JSON.stringify(manifest), ROUTER_REQUIRED_TIER: 'zde', ROUTER_CHANNEL: channel,
      ROUTER_TLS_REQUIRE_PQ: 'true', ROUTER_EXTRA_CA_CERT: ca, ROUTER_PQ_VOUCHER_KEY: pem,
      ROUTER_PQ_VOUCHER_SALT: pqSalt, ANCHOR_PROVIDER_URL: rpcUrl, ANCHOR_WALLET: keypair,
      ROUTER_MAX_CHARGE: '10', ROUTER_BRIDGE_TOKEN: token,
    });
    response = await fetch('http://127.0.0.1:' + bridgePort + '/v1/messages', {
      ...request, headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    });
  } else {
    const client = createRouterFetch({ ...buyer, manifest, tier: 'zde', maxChargeUnits: 10n });
    response = await client('https://buyer.invalid/v1/messages', request);
  }
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  assert.equal(body.content[0].text, 'Answered');
  assert.deepEqual(amounts, [5n, 3n]);
  const journal = openVoucherStore(database);
  assert.equal(journal.latest(network, buyer.program, channel).cumulativeUnits, '8');
  journal.close();
}
