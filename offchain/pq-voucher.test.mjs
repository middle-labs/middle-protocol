import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmod, mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadPqSigner, requirePqVouchers, verifyPqPayment } from './pq-voucher.mjs';

const genesis = Buffer.alloc(32, 1);
const address = '11111111111111111111111111111111';

test('offline keygen, V2 channel binding and strict payment verification', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'pq-buyer-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'buyer.pem');
  const generate = () => JSON.parse(execFileSync(process.execPath, ['offchain/cli.mjs', 'pq-keygen', '--out', path],
    { stdio: ['ignore', 'pipe', 'pipe'] }));
  const output = generate();
  assert.deepEqual(Object.keys(output), ['pqSalt']);
  assert.throws(generate);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  const env = { ROUTER_PQ_VOUCHER_KEY: path, ROUTER_PQ_VOUCHER_SALT: output.pqSalt };
  const key = await loadPqSigner(genesis, env);
  const state = { channelId: key.channelId, deposit: 20n, settled: 0n };
  const bound = key.bind(address, address, state);
  const bytes = Buffer.from('intent');
  const intent = { pqPublicKey: bound.pqPublicKey, pqSalt: bound.pqSalt, pqSignature: bound.signIntent(bytes) };
  const voucher = { cumulativeUnits: '5', pqSignature: bound.signVoucher(5n) };
  const verify = (i, v, required = false, network = genesis) =>
    verifyPqPayment(network, address, address, state, v, required, i, bytes);

  assert.equal(verify(intent, voucher, true), true);
  assert.equal(verify(undefined, { ...intent, ...voucher }, true), true);
  assert.equal(verify({}, {}), false);
  assert.throws(() => verify({}, {}, true));
  for (const field of Object.keys(intent)) {
    assert.throws(() => verify({ ...intent, [field]: undefined }, voucher));
    assert.throws(() => verify({ ...intent, [field]: null }, voucher));
  }
  assert.throws(() => verify(intent, { ...voucher, pqSignature: undefined }));
  assert.throws(() => verify(intent, { ...voucher, pqSignature: intent.pqSignature }));
  assert.throws(() => verify(intent, { ...voucher, cumulativeUnits: '6' }));
  assert.throws(() => verify({ ...intent, pqSignature: voucher.pqSignature }, voucher));
  assert.throws(() => verify({ ...intent, pqSalt: 'AB'.repeat(32) }, voucher));
  assert.throws(() => verify(intent, voucher, false, Buffer.alloc(32, 2)));
  assert.throws(() => bound.signVoucher(21n));
  const rotated = await loadPqSigner(genesis, { ...env, ROUTER_PQ_VOUCHER_SALT: 'ab'.repeat(32) });
  assert.throws(() => rotated.bind(address, address, state), /does not match/);
  await chmod(path, 0o644);
  await assert.rejects(loadPqSigner(genesis, env), /0600/);
});

test('missing and malformed signing policy cannot silently enable legacy signing', async () => {
  assert.equal(await loadPqSigner(genesis, {}), undefined);
  assert.throws(() => requirePqVouchers({ ROUTER_REQUIRE_PQ_VOUCHERS: 'ture' }));
  await assert.rejects(loadPqSigner(genesis, { ROUTER_REQUIRE_PQ_VOUCHERS: 'true' }));
  await assert.rejects(loadPqSigner(genesis, { ROUTER_PQ_VOUCHER_SALT: 'ab'.repeat(32) }));
});
