import assert from "node:assert/strict";
import { randomUUID, X509Certificate, createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, request as proxyRequest } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { connectTinfoil, TINFOIL_DEPLOYMENT_PATH } from "/router/packages/transport/dist/tinfoil.js";
import { chargeFor, CUMULATIVE_HEADER, hashManifest, ROUTER_PATHS } from "/router/packages/protocol/dist/index.js";

const tinfoil = process.env.VERIFY_MODE === "tinfoil";
const provider = tinfoil ? "http://127.0.0.1:8080" : "https://127.0.0.1:8443";
const manifest = JSON.parse(process.env.ROUTER_MANIFEST_JSON);
const manifestHash = hashManifest(manifest).toString("hex");
const network = process.env.ROUTER_CHAIN_GENESIS;
const program = process.env.ROUTER_PROGRAM_ID;
const marker = `zdrmarker${randomUUID().replace(/[^a-f]/g, "")}`;
const signature = Buffer.alloc(64, 1).toString("base64");
// The reference model reports two input tokens and one output token for every request below.
const usage = { input: 2, output: 1, cacheRead: 0, cacheWrite: 0 };
const upfront = BigInt(manifest.minimumCharge);
const charge = chargeFor(manifest, usage);
// A charge above the minimum is quoted and released; otherwise the first reply carries the answer.
const quoted = charge > upfront;
const maxCharge = String(charge < 10n ? 10n : charge);
// A channel the paid requests never touch, so the provider's pause and journal for `program` stay as they were.
const unpaidChannel = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const commits = [];
const committed = (channel) => commits.filter((commit) => commit.channel === channel).map((commit) => commit.amount);
let decide = async () => 204;
const listen = (server, port) => new Promise((resolve, reject) =>
  server.once("error", reject).listen(port, "127.0.0.1", resolve));

const billing = createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const body = Buffer.concat(chunks).toString("utf8");
  assert.ok(!new RegExp(`${marker}|excellent|terrible|positive|negative`).test(body));
  assert.equal(request.headers.authorization, `Bearer ${process.env.ROUTER_PAYMENT_TOKEN}`);
  const fields = JSON.parse(body);
  assert.equal(request.url, "/commit");
  assert.deepEqual(Object.keys(fields).sort(), ["amount", "intent", "voucher"]);
  commits.push({ channel: fields.intent.channel, amount: fields.amount });
  response.writeHead(await decide()).end();
});

let shim;
await listen(billing, 5001);
try {
  for (let attempt = 0; ; attempt++) {
    try {
      const ready = await fetch(provider + "/v1/models", { signal: AbortSignal.timeout(1000) });
      assert.equal(ready.status, 200);
      await ready.arrayBuffer();
      break;
    } catch (error) {
      if (attempt >= 39) throw error;
      await sleep(250);
    }
  }

  if (tinfoil) {
    // Simulate the enclave's ingress using a trusted local TLS fixture.
    const cert = await readFile("/fixtures/cert.pem");
    const key = await readFile("/fixtures/key.pem");
    let delivered = 0;
    shim = createTlsServer({ cert, key, minVersion: "TLSv1.3" }, (request, response) => {
      assert.equal(request.url, TINFOIL_DEPLOYMENT_PATH);
      delivered++;
      proxyRequest(provider + request.url, (upstream) => {
        response.writeHead(upstream.statusCode, upstream.headers);
        upstream.pipe(response);
      }).end();
    });
    await listen(shim, 8443);
    const tlsPublicKey = createHash("sha256")
      .update(new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).digest("hex");
    const config = { endpoint: manifest.endpoint, ...manifest.privacy, network, program, manifestHash };
    const proof = {
      securityVerified: true, configRepo: config.configRepo, releaseDigest: config.releaseDigest,
      enclaveHost: "127.0.0.1:8443", enclaveFingerprint: "fixture", tlsPublicKey,
    };
    const signal = AbortSignal.timeout(5000);
    assert.equal((await connectTinfoil(config, async () => proof)(signal)).publicKey, tlsPublicKey);
    const substitute = connectTinfoil(config, async () => ({ ...proof, tlsPublicKey: "aa".repeat(32) }));
    await assert.rejects(substitute(signal), /TLS key differs/);
    assert.equal(delivered, 1);
  }

  const post = (path, body) => fetch(provider + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const within = (promise, milliseconds) => Promise.race([
    promise.then(() => true), sleep(milliseconds, undefined, { ref: false }).then(() => false),
  ]);
  const voucher = (cumulative) => ({ cumulativeUnits: String(cumulative), signature });
  const spendIntent = (channel, baseline) => ({
    network, program, channel, manifestHash, nonce: randomUUID(), path: "/v1/responses",
    baseline: String(baseline), maxCharge, expiresAt: Date.now() + 15_000, signature,
  });
  const startBody = (intent, word) => ({
    intent, voucher: voucher(BigInt(intent.baseline) + upfront),
    payload: { model: manifest.model, input: `${word} ${marker}`, store: false, max_output_tokens: 128 },
  });
  const prompts = [["excellent", "positive"], ["terrible", "negative"]];
  const expected = [];
  let baseline = 0n;
  for (const [word, label] of prompts) {
    const intent = spendIntent(program, baseline);
    const first = await post(ROUTER_PATHS.start, startBody(intent, word));
    expected.push(String(upfront));
    assert.equal(first.status, quoted ? 202 : 200);
    assert.equal(first.headers.get(CUMULATIVE_HEADER), String(baseline + upfront));
    if (quoted) {
      const text = await first.text();
      assert.ok(!new RegExp(`${marker}|${label}`).test(text));
      const quote = JSON.parse(text);
      assert.deepEqual(Object.keys(quote).sort(), ["charge", "usage"]);
      assert.deepEqual(quote.usage, usage);
      assert.equal(quote.charge, String(charge));
      assert.deepEqual(committed(program), expected);

      const release = (cumulative) => post(ROUTER_PATHS.release, { nonce: intent.nonce, voucher: voucher(cumulative) });
      const declined = await release(baseline + charge + 1n);
      assert.equal(declined.status, 402);
      assert.ok(!(await declined.text()).includes(label));
      assert.deepEqual(committed(program), expected);
      const result = await release(baseline + charge);
      expected.push(String(charge - upfront));
      assert.equal(result.status, 200);
      assert.equal(result.headers.get("cache-control"), "no-store");
      assert.equal(result.headers.get(CUMULATIVE_HEADER), String(baseline + charge));
      assert.equal((await result.json()).output[0].content[0].text, label);
      assert.deepEqual(committed(program), expected);
      const replay = await release(baseline + charge);
      assert.equal(replay.status, 409);
      await replay.arrayBuffer();
    } else {
      assert.equal(first.headers.get("cache-control"), "no-store");
      assert.equal((await first.json()).output[0].content[0].text, label);
      assert.deepEqual(committed(program), expected);
    }
    baseline += charge;
  }

  // Nothing the model produced may leave before the first voucher is journaled.
  const noOutput = async (reply) => {
    assert.equal(reply.status, 402);
    assert.equal(reply.headers.get(CUMULATIVE_HEADER), null);
    const text = await reply.text();
    assert.ok(!new RegExp(`${marker}|positive|negative|"usage"|"charge"`).test(text));
  };
  const arrived = Promise.withResolvers();
  const opened = Promise.withResolvers();
  decide = async () => {
    arrived.resolve();
    await opened.promise;
    return 402;
  };
  const waiting = post(ROUTER_PATHS.start, startBody(spendIntent(unpaidChannel, 0n), prompts[0][0]));
  assert.ok(await within(arrived.promise, 2000), "Billing never received the first voucher");
  assert.equal(await within(waiting, 300), false, "The provider replied while billing held the first voucher");
  opened.resolve();
  await noOutput(await waiting);
  decide = async () => 402;
  await noOutput(await post(ROUTER_PATHS.start, startBody(spendIntent(unpaidChannel, 0n), prompts[0][0])));
  assert.deepEqual(committed(unpaidChannel), [String(upfront), String(upfront)]);
  assert.equal(commits.length, expected.length + 2);
  console.log(JSON.stringify({
    mode: process.env.VERIFY_MODE, requests: prompts.length, outputBeforeVoucher: false,
    replayRejected: quoted || undefined, billingContent: "payment fields only",
    substituteTlsKeyRejected: tinfoil || undefined,
  }));
} finally {
  billing.closeAllConnections();
  billing.close();
  shim?.closeAllConnections();
  shim?.close();
}
