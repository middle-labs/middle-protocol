import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test, type TestContext } from "node:test";
import { Effect } from "effect";
import { createAnthropic } from "@untethered-router/anthropic";
import { createOpenAI } from "@untethered-router/openai";
import { createRouterFetch, createRouterSession, type RouterClientOptions } from "@untethered-router/client";
import { CUMULATIVE_HEADER, decodeManifest, hashManifest, ROUTER_PATHS, type TokenUsage } from "@untethered-router/protocol";
import { TINFOIL_DEPLOYMENT_PATH } from "@untethered-router/transport";
import { judgeIncrement } from "./increment.js";
import { createProviderService, PaymentRefused, PaymentUnavailable, type PaymentAuthorizer } from "./service.js";
import type { InferenceResult } from "./wire.js";

const address = "11111111111111111111111111111111";
const fixture = decodeManifest({
  version: 3, endpoint: "https://provider.example", provider: address, model: "local-chat",
  prices: { input: "1000000", output: "2000000", cacheRead: "400000", cacheWrite: "500000" },
  minimumCharge: "5",
  privacy: { tier: "zde", policyHash: "12".repeat(32) },
});
const upfront = 5n;
// Charges 8, which is 3 above the minimum; light charges the minimum.
const heavy: TokenUsage = { input: 3, output: 2, cacheRead: 2, cacheWrite: 0 };
const light: TokenUsage = { input: 1, output: 1, cacheRead: 0, cacheWrite: 0 };

const signature = Buffer.alloc(64, 23).toString("base64");
const payload = { model: fixture.model, messages: [{ role: "user", content: "synthetic-marker" }], max_tokens: 9 };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
let nonces = 0;

// The journal as the payment process keeps it: one position per channel, advanced by exact increments.
function fakeChain(gate: (attempt: number) => Effect.Effect<void, PaymentRefused | PaymentUnavailable> = () => Effect.void) {
  const chain = { paid: 0n, attempts: 0, amounts: [] as bigint[] };
  const payments: PaymentAuthorizer = {
    commit(intent, amount, voucher) {
      return Effect.gen(function* () {
        chain.attempts++;
        yield* gate(chain.attempts);
        const cumulative = BigInt(voucher.cumulativeUnits);
        const verdict = judgeIncrement({
          baseline: BigInt(intent.baseline), maxCharge: BigInt(intent.maxCharge), amount, cumulative,
          paid: chain.paid, deposit: 1_000_000n,
        });
        if (!verdict.ok) return yield* Effect.fail(new PaymentRefused(verdict.recorded));
        chain.paid = cumulative;
        chain.amounts.push(amount);
      });
    },
  };
  return { chain, payments };
}

function metered(payments: PaymentAuthorizer, usage: () => TokenUsage = () => heavy) {
  const calls = { infer: 0 };
  const service = createProviderService({
    manifest: fixture,
    model: {
      count() { return Effect.succeed(6); },
      infer() {
        return Effect.try({
          try: (): InferenceResult => {
            calls.infer++;
            return { content: [{ type: "text", text: "Answered" }], stopReason: "end_turn", usage: usage() };
          },
          catch: (cause) => (cause instanceof Error ? cause : new Error(String(cause))),
        });
      },
    },
    payments,
  });
  return { service, calls };
}

function intentFor(maxCharge: string, lifetimeMs: number, baseline = "0") {
  return {
    network: address, program: address, channel: address, manifestHash: hashManifest(fixture).toString("hex"),
    nonce: `00000000-0000-4000-8000-${String(++nonces).padStart(12, "0")}`, path: "/v1/messages",
    baseline, maxCharge, expiresAt: Date.now() + lifetimeMs, signature,
  };
}

function post(service: (request: Request) => Effect.Effect<Response>, path: string, body: unknown) {
  return Effect.runPromise(service(new Request(`https://provider.example${path}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  })));
}

type Service = (request: Request) => Effect.Effect<Response>;
type Intent = ReturnType<typeof intentFor>;

function startWith(service: Service, intent: Intent, cumulative = BigInt(intent.baseline) + upfront) {
  return post(service, ROUTER_PATHS.start, { intent, voucher: { cumulativeUnits: String(cumulative), signature }, payload });
}

function startRequest(service: Service, baseline = 0n, maxCharge = "10", lifetimeMs = 60_000) {
  const intent = intentFor(maxCharge, lifetimeMs, String(baseline));
  return { intent, sent: startWith(service, intent) };
}

function releaseRequest(service: Service, intent: Intent, cumulative: bigint) {
  return post(service, ROUTER_PATHS.release, { nonce: intent.nonce, voucher: { cumulativeUnits: String(cumulative), signature } });
}

test("official Anthropic and OpenAI SDKs complete paid calls with one commit when the charge is the minimum and two otherwise", async (t) => {
  let usage = heavy;
  const voucherAmounts: bigint[] = [];
  const routed: string[] = [];
  const { chain, payments } = fakeChain();
  const { service } = metered({
    commit(intent, amount, voucher) {
      return Effect.gen(function* () {
        assert.match(intent.signature, /^[A-Za-z0-9+/]+==$/);
        assert.notEqual(intent.manifestHash, "");
        assert.equal(Object.hasOwn(intent, "payload"), false);
        yield* payments.commit(intent, amount, voucher);
      });
    },
  }, () => usage);
  t.mock.method(globalThis, "fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path.startsWith("/v1/router/")) routed.push(path);
    return Effect.runPromise(service(request));
  });
  const base: RouterClientOptions = {
    manifest: fixture, tier: "zde", network: address, program: address, channel: address,
    manifestHash: hashManifest(fixture).toString("hex"), startingCumulativeUnits: 0n, maxChargeUnits: 10n,
    wallet: {
      async signIntent() { return Buffer.alloc(64, 23); },
      async signVoucher(amount) { voucherAmounts.push(amount); return Buffer.alloc(64, 24); },
    },
  };
  const prompt = [{ role: "user" as const, content: "synthetic-marker" }];
  const anthropic = createAnthropic(base);
  const message = await anthropic.messages.create({ model: fixture.model, messages: prompt, max_tokens: 9 });
  assert.deepEqual(message.content, [{ type: "text", text: "Answered" }]);
  assert.deepEqual(routed, [ROUTER_PATHS.start, ROUTER_PATHS.release]);
  assert.deepEqual(chain.amounts, [5n, 3n]);
  const listed = await anthropic.models.list();
  assert.equal(listed.data[0]?.display_name, fixture.model);
  assert.equal(routed.length, 2);

  const openai = createOpenAI({ ...base, startingCumulativeUnits: 8n });
  usage = light;
  const response = await openai.responses.create({ model: fixture.model, input: "synthetic-marker", store: false });
  assert.equal(response.output_text, "Answered");
  assert.deepEqual(routed.slice(2), [ROUTER_PATHS.start]);
  usage = heavy;
  const completion = await openai.chat.completions.create({ model: fixture.model, messages: prompt, stream: false });
  assert.equal(completion.choices[0]?.message.content, "Answered");
  assert.deepEqual(routed.slice(3), [ROUTER_PATHS.start, ROUTER_PATHS.release]);
  assert.deepEqual(chain.amounts, [5n, 3n, 5n, 5n, 3n]);
  assert.deepEqual(voucherAmounts, [5n, 8n, 13n, 18n, 21n]);
  assert.equal(chain.paid, 21n);
});

test("nothing output-dependent leaves before the first voucher is journaled", async () => {
  let open!: () => void;
  const gate = new Promise<void>((resolve) => { open = resolve; });
  const held = fakeChain((attempt) => (attempt === 1 ? Effect.promise(() => gate) : Effect.void));
  const { service, calls } = metered(held.payments);
  let replied = false;
  const { sent } = startRequest(service);
  void sent.then(() => { replied = true; });
  await sleep(50);
  assert.equal(replied, false);
  assert.equal(calls.infer, 0);
  open();
  const quote = await sent;
  assert.equal(quote.status, 202);
  assert.equal(quote.headers.get(CUMULATIVE_HEADER), "5");
  assert.equal(calls.infer, 1);

  const refusals: [PaymentRefused | PaymentUnavailable, number, string | null][] = [
    [new PaymentRefused(), 402, null], [new PaymentRefused(7n), 409, "7"], [new PaymentUnavailable(), 502, null],
  ];
  for (const [refusal, status, position] of refusals) {
    const refused = metered(fakeChain(() => Effect.fail(refusal)).payments);
    const response = await startRequest(refused.service).sent;
    assert.equal(response.status, status);
    assert.equal(response.headers.get(CUMULATIVE_HEADER), position);
    assert.doesNotMatch(await response.text(), /usage|"charge"|Answered/);
    assert.equal(refused.calls.infer, 0);
  }
});

test("refusals before the journal write move no money and carry no position", async () => {
  const { chain, payments } = fakeChain();
  const { service, calls } = metered(payments);
  const intent = intentFor("10", 60_000);
  const refusals = [
    await startWith(service, intentFor("4", 60_000)),
    await startWith(service, intent, upfront + 1n),
    await post(service, ROUTER_PATHS.start, {
      intent, voucher: { cumulativeUnits: "5", signature }, payload: { ...payload, model: "other-model" },
    }),
    await post(service, ROUTER_PATHS.release, { nonce: intent.nonce, voucher: { cumulativeUnits: "8", signature }, extra: 1 }),
    await post(service, ROUTER_PATHS.release, { nonce: "not-a-nonce", voucher: { cumulativeUnits: "8", signature } }),
    await post(service, ROUTER_PATHS.release, { nonce: intent.nonce, voucher: { cumulativeUnits: "8", signature } }),
  ];
  assert.deepEqual(refusals.map((response) => response.status), [400, 402, 404, 400, 400, 409]);
  assert.equal(refusals.some((response) => response.headers.has(CUMULATIVE_HEADER)), false);
  assert.equal(chain.attempts, 0);
  assert.equal(calls.infer, 0);
});

test("an abandoned quote keeps the first voucher and pauses the channel for a doubling interval", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const { chain, payments } = fakeChain();
  const { service } = metered(payments);
  const quote = (lifetimeMs: number) => startRequest(service, chain.paid, "10", lifetimeMs).sent;

  assert.equal((await quote(200)).status, 202);
  await sleep(400);
  const paused = await quote(60_000);
  assert.equal(paused.status, 429);
  assert.equal(paused.headers.get(CUMULATIVE_HEADER), null);
  assert.equal(((await paused.json()) as { error: { message: string } }).error.message, "Channel is paused after an unpaid quote");
  assert.deepEqual(chain.amounts, [5n]);
  t.mock.timers.tick(29_999);
  assert.equal((await quote(60_000)).status, 429);
  t.mock.timers.tick(1);
  assert.equal((await quote(200)).status, 202);
  await sleep(400);
  t.mock.timers.tick(59_999);
  assert.equal((await quote(60_000)).status, 429);
  t.mock.timers.tick(1);
  assert.equal((await quote(200)).status, 202);
  assert.deepEqual(chain.amounts, [5n, 5n, 5n]);
  assert.equal(chain.paid, 15n);
});

test("a charge above the cap keeps the first voucher, answers 402 with the position and pauses the channel", async () => {
  const { chain, payments } = fakeChain();
  const { service } = metered(payments);
  const capped = await startRequest(service, 0n, "7").sent;
  assert.equal(capped.status, 402);
  assert.equal(capped.headers.get(CUMULATIVE_HEADER), "5");
  assert.equal(chain.paid, 5n);
  const next = await startRequest(service, 5n).sent;
  assert.equal(next.status, 429);
  assert.equal(next.headers.get(CUMULATIVE_HEADER), null);
  assert.deepEqual(chain.amounts, [5n]);
});

test("a model error after the first voucher answers 502 with the position and asks for no second voucher", async () => {
  const failures: (() => TokenUsage)[] = [
    () => { throw new Error("upstream detail"); },
    () => ({ ...heavy, output: 99 }),
  ];
  for (const usage of failures) {
    const { chain, payments } = fakeChain();
    const { service, calls } = metered(payments, usage);
    const failed = await startRequest(service).sent;
    assert.equal(failed.status, 502);
    assert.equal(failed.headers.get(CUMULATIVE_HEADER), "5");
    assert.doesNotMatch(await failed.text(), /upstream detail|usage|"charge"/);
    assert.deepEqual(chain.amounts, [5n]);
    assert.equal(calls.infer, 1);
    // No pause: the next request is served and pays its own first voucher.
    const next = await startRequest(service, 5n).sent;
    assert.equal(next.status, 502);
    assert.equal(next.headers.get(CUMULATIVE_HEADER), "10");
    assert.deepEqual(chain.amounts, [5n, 5n]);
  }
});

test("a refused remainder keeps the first voucher, releases nothing and pauses the channel", async () => {
  const { chain, payments } = fakeChain((attempt) => (attempt === 2 ? Effect.fail(new PaymentRefused()) : Effect.void));
  const { service } = metered(payments);
  const { intent, sent } = startRequest(service);
  assert.equal((await sent).status, 202);
  const refused = await releaseRequest(service, intent, 8n);
  assert.equal(refused.status, 402);
  assert.equal(refused.headers.get(CUMULATIVE_HEADER), null);
  assert.doesNotMatch(await refused.text(), /Answered/);
  assert.equal(chain.paid, 5n);
  assert.equal((await releaseRequest(service, intent, 8n)).status, 409);
  assert.equal((await startRequest(service, 5n).sent).status, 429);
  assert.deepEqual(chain.amounts, [5n]);
  assert.equal(chain.attempts, 2);
});

test("a release must match the quote and two parallel releases cause one commit", async () => {
  let open!: () => void;
  const gate = new Promise<void>((resolve) => { open = resolve; });
  const { chain, payments } = fakeChain((attempt) => (attempt === 2 ? Effect.promise(() => gate) : Effect.void));
  const { service } = metered(payments);
  const { intent, sent } = startRequest(service);
  assert.equal((await sent).status, 202);
  assert.equal((await releaseRequest(service, intent, 9n)).status, 402);
  assert.equal(chain.attempts, 1);

  const both = Promise.all([releaseRequest(service, intent, 8n), releaseRequest(service, intent, 8n)]);
  await sleep(50);
  open();
  const replies = await both;
  assert.deepEqual(replies.map((response) => response.status).sort(), [200, 409]);
  const released = replies.find((response) => response.status === 200)!;
  assert.equal(released.headers.get(CUMULATIVE_HEADER), "8");
  assert.deepEqual(((await released.json()) as { content: unknown }).content, [{ type: "text", text: "Answered" }]);
  assert.deepEqual(chain.amounts, [5n, 3n]);
  assert.equal(chain.attempts, 2);
  assert.equal((await startRequest(service, 8n).sent).status, 202);
});

test("a replayed first voucher is refused without a second generation", async () => {
  const { chain, payments } = fakeChain();
  const first = metered(payments, () => light);
  const { intent, sent } = startRequest(first.service);
  const paid = await sent;
  assert.equal(paid.status, 200);
  assert.equal(paid.headers.get(CUMULATIVE_HEADER), "5");

  const restarted = metered(payments, () => light);
  const replay = await startWith(restarted.service, intent);
  assert.equal(replay.status, 409);
  assert.equal(replay.headers.get(CUMULATIVE_HEADER), "5");
  assert.equal(restarted.calls.infer, 0);

  const held = metered(payments);
  const quote = startRequest(held.service, 5n);
  assert.equal((await quote.sent).status, 202);
  const concurrent = await startWith(held.service, quote.intent);
  assert.equal(concurrent.status, 409);
  assert.equal(concurrent.headers.get(CUMULATIVE_HEADER), null);
  assert.equal(held.calls.infer, 1);
  assert.deepEqual(chain.amounts, [5n, 5n]);
});

test("the Tinfoil allowlist lists every ROUTER_PATHS value", async () => {
  const config = await readFile(new URL("../../../deploy/zdr/tinfoil-config.example.yml", import.meta.url), "utf8");
  const listed = [...config.matchAll(/^\s+- (\/\S+)\s*$/gm)].map((match) => match[1]);
  for (const path of Object.values(ROUTER_PATHS)) assert.ok(listed.includes(path), `${path} is not allowlisted`);
  const routerPaths = listed.filter((path) => path.startsWith("/v1/router/")).sort();
  assert.deepEqual(routerPaths, [...Object.values(ROUTER_PATHS), TINFOIL_DEPLOYMENT_PATH].sort());
});

// ===== The buyer, against a scripted provider =====

type Sent = { path: string; body: { intent?: { baseline: string; nonce: string } } };
const messagesUrl = "http://127.0.0.1/v1/messages";

function buyer(overrides: Partial<RouterClientOptions> = {}) {
  const signed: bigint[] = [];
  const options: RouterClientOptions = {
    manifest: fixture, tier: "zde", network: address, program: address, channel: address,
    manifestHash: hashManifest(fixture).toString("hex"), startingCumulativeUnits: 0n, maxChargeUnits: 100n,
    wallet: {
      async signIntent() { return Buffer.alloc(64, 23); },
      async signVoucher(amount) { signed.push(amount); return Buffer.alloc(64, 24); },
    },
    ...overrides,
  };
  return { options, signed };
}

function scripted(t: TestContext, reply: (sent: Sent, baseline: bigint, turn: number) => Response | Promise<Response>) {
  const calls: Sent[] = [];
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    const sent: Sent = { path: new URL(request.url).pathname, body: await request.json() as Sent["body"] };
    calls.push(sent);
    return reply(sent, BigInt(sent.body.intent?.baseline ?? 0), calls.length - 1);
  });
  return calls;
}

const baselines = (calls: Sent[]) => calls.filter((call) => call.path === ROUTER_PATHS.start).map((call) => call.body.intent!.baseline);
const at = (position: bigint) => ({ [CUMULATIVE_HEADER]: String(position) });
const answered = (position: bigint) => Response.json({ content: "ok" }, { headers: at(position) });
const quoted = (usage: TokenUsage, charge: string, position: bigint) =>
  Response.json({ usage, charge }, { status: 202, headers: at(position) });
const failed = (status: number, position?: bigint) =>
  Response.json({ error: { message: "provider detail" } }, { status, headers: position === undefined ? {} : at(position) });
const send = (client: typeof fetch, body: unknown = { max_tokens: 9 }) =>
  client(messagesUrl, { method: "POST", body: JSON.stringify(body) });

test("the buyer refuses a spend cap below the minimum charge at construction", () => {
  const { options } = buyer();
  assert.throws(() => createRouterSession({ ...options, maxChargeUnits: 4n }), /minimum charge/);
  assert.doesNotThrow(() => createRouterSession({ ...options, maxChargeUnits: 5n }));
});

test("the buyer refuses privacy downgrade, altered quotes and ambiguous retry charges", async (t) => {
  const { options, signed } = buyer({ maxChargeUnits: 10n });
  let reply: () => Response | Promise<Response> = () => Promise.reject(new Error("Connection interrupted"));
  let attempts = 0;
  t.mock.method(globalThis, "fetch", () => { attempts++; return reply(); });
  assert.throws(() => createRouterFetch({ ...options, tier: "attested-e2ee" }), /privacy/);
  const client = createRouterFetch(options);
  assert.equal((await send(client, {})).status, 502);
  assert.equal((await send(client, {})).status, 502);
  // An interrupted call leaves the minimum charge signed and unresolved; the next call signs the same number again.
  assert.deepEqual(signed, [5n, 5n]);
  reply = () => quoted(light, "6", 5n);
  assert.equal((await send(client, {})).status, 502);
  assert.deepEqual(signed, [5n, 5n, 5n]);
  assert.equal(attempts, 3);
  const reconnect = createRouterSession(options);
  reconnect.markDeliveryUncertain();
  assert.equal((await reconnect.fetch(messagesUrl, { method: "POST", body: "{}" })).status, 409);
  assert.equal(attempts, 3);
});

test("the first voucher is signed before the first reply and an altered quote gets no second voucher", async (t) => {
  const { options, signed } = buyer({ maxChargeUnits: 100n });
  const altered = [
    { usage: light, charge: "6", body: { max_tokens: 9 } },
    { usage: { ...light, output: 5 }, charge: "11", body: { max_tokens: 4 } },
    { usage: light, charge: "5", body: { max_tokens: 9 } },
    { usage: { ...light, input: 200 }, charge: "202", body: { max_tokens: 9 } },
  ];
  const signedAtReply: bigint[][] = [];
  const calls = scripted(t, (_sent, baseline, turn) => {
    signedAtReply.push([...signed]);
    return quoted(altered[turn]!.usage, altered[turn]!.charge, baseline + upfront);
  });
  const client = createRouterFetch(options);
  for (const quote of altered) {
    const reply = await send(client, quote.body);
    assert.equal(reply.status, 502);
    assert.match(await reply.text(), /minimum charge was paid/);
  }
  assert.deepEqual(signedAtReply, [[5n], [5n, 10n], [5n, 10n, 15n], [5n, 10n, 15n, 20n]]);
  assert.deepEqual(signed, [5n, 10n, 15n, 20n]);
  assert.deepEqual(baselines(calls), ["0", "5", "10", "15"]);
  assert.equal(calls.every((call) => call.path === ROUTER_PATHS.start), true);
});

test("a provider-reported position is adopted only if the buyer signed it", async (t) => {
  const { options, signed } = buyer();
  const behind = (baseline: bigint) => failed(409, baseline + upfront);
  const replies = [
    behind, (baseline: bigint) => answered(baseline + upfront),
    behind, behind,
    () => failed(409, 99n),
  ];
  const calls = scripted(t, (_sent, baseline, turn) => replies[turn]!(baseline));
  const client = createRouterFetch(options);

  // The provider already journaled voucher 1: the buyer adopts it and sends once more from there.
  const resent = await send(client);
  assert.equal(resent.status, 200);
  assert.deepEqual(baselines(calls), ["0", "5"]);
  assert.deepEqual(signed, [5n, 10n]);

  // A provider that keeps naming signed positions gets one re-send per call, not a loop.
  assert.equal((await send(client)).status, 502);
  assert.deepEqual(baselines(calls.slice(2)), ["10", "15"]);
  assert.deepEqual(signed, [5n, 10n, 15n, 20n]);

  // A position the buyer never signed halts the session without another signature.
  const diverged = await send(client);
  assert.equal(diverged.status, 409);
  assert.match(await diverged.text(), /Reconcile before retrying/);
  assert.deepEqual(signed, [5n, 10n, 15n, 20n, 25n]);
  assert.equal((await send(client)).status, 409);
  assert.equal(calls.length, 5);
  assert.equal(signed.length, 5);
});

test("a lost release is resolved from the provider's position on the next call", async (t) => {
  const { options, signed } = buyer();
  const replies = [
    (baseline: bigint) => quoted(heavy, "8", baseline + upfront),
    () => failed(502),
    () => failed(409, 8n),
    (baseline: bigint) => answered(baseline + upfront),
  ];
  const calls = scripted(t, (_sent, baseline, turn) => replies[turn]!(baseline));
  const client = createRouterFetch(options);
  assert.equal((await send(client)).status, 502);
  assert.deepEqual(calls.map((call) => call.path), [ROUTER_PATHS.start, ROUTER_PATHS.release]);
  assert.deepEqual(signed, [5n, 8n]);

  assert.equal((await send(client)).status, 200);
  assert.deepEqual(baselines(calls.slice(2)), ["5", "8"]);
  assert.deepEqual(signed, [5n, 8n, 10n, 13n]);
});

test("unearned money never exceeds the spend cap and a later delivery does not refill it", async (t) => {
  const { options, signed } = buyer({ maxChargeUnits: 15n });
  const lost = (baseline: bigint) => failed(502, baseline + upfront);
  const replies = [lost, lost, (baseline: bigint) => answered(baseline + upfront), lost];
  const calls = scripted(t, (_sent, baseline, turn) => replies[turn]!(baseline));
  const client = createRouterFetch(options);
  assert.deepEqual([
    (await send(client)).status, (await send(client)).status, (await send(client)).status, (await send(client)).status,
  ], [502, 502, 200, 502]);
  assert.deepEqual(signed, [5n, 10n, 15n, 20n]);

  const spent = await send(client);
  assert.equal(spent.status, 409);
  assert.match(await spent.text(), /Reconcile before retrying/);
  assert.equal((await send(client)).status, 409);
  assert.equal(calls.length, 4);
  assert.deepEqual(signed, [5n, 10n, 15n, 20n]);
});

test("markDeliveryUncertain halts the session after a delivered answer", async (t) => {
  const { options, signed } = buyer();
  const calls = scripted(t, (_sent, baseline) => answered(baseline + upfront));
  const session = createRouterSession(options);
  const delivered = await send(session.fetch);
  assert.equal(delivered.status, 200);
  assert.equal(delivered.headers.get(CUMULATIVE_HEADER), "5");
  session.markDeliveryUncertain();
  assert.equal((await send(session.fetch)).status, 409);
  assert.equal(calls.length, 1);
  assert.deepEqual(signed, [5n]);
});

function labelWallet(counts: { intents: number; vouchers: number }) {
  return {
    async signIntent() { counts.intents++; return Buffer.alloc(64, 23); },
    async signVoucher() { counts.vouchers++; return Buffer.alloc(64, 24); },
  };
}

test("a refused label gate answers 403 and signs nothing", async (t) => {
  const counts = { intents: 0, vouchers: 0, fetch: 0 };
  const { options } = buyer({
    trust: { check: async () => "soc2 (lapsed)" },
    wallet: labelWallet(counts),
  });
  t.mock.method(globalThis, "fetch", () => { counts.fetch++; return Promise.resolve(Response.json({})); });
  const session = createRouterSession(options);
  assert.equal((await send(session.fetch, payload)).status, 403);
  assert.deepEqual(counts, { intents: 0, vouchers: 0, fetch: 0 });
});

test("a label gate that admits lets the paid request through", async (t) => {
  const asked = { count: 0 };
  const { payments } = fakeChain();
  const { service } = metered(payments);
  t.mock.method(globalThis, "fetch", (input: RequestInfo | URL, init?: RequestInit) =>
    Effect.runPromise(service(new Request(input, init))));
  const { options } = buyer({
    trust: { check: async () => { asked.count++; return undefined; } },
  });
  const session = createRouterSession(options);
  assert.equal((await send(session.fetch, payload)).status, 200);
  assert.equal(asked.count, 1);
});

test("a label gate that throws fails closed", async (t) => {
  const counts = { intents: 0, vouchers: 0, fetch: 0 };
  const { options } = buyer({
    trust: { check: () => Promise.reject(new Error("rpc down")) },
    wallet: labelWallet(counts),
  });
  t.mock.method(globalThis, "fetch", () => { counts.fetch++; return Promise.resolve(Response.json({})); });
  const session = createRouterSession(options);
  assert.equal((await send(session.fetch, payload)).status, 403);
  assert.deepEqual(counts, { intents: 0, vouchers: 0, fetch: 0 });
});

test("free routes ignore the label gate", async (t) => {
  const asked = { count: 0 };
  const { payments } = fakeChain();
  const { service } = metered(payments);
  t.mock.method(globalThis, "fetch", (input: RequestInfo | URL, init?: RequestInit) =>
    Effect.runPromise(service(new Request(input, init))));
  const { options } = buyer({
    trust: { check: async () => { asked.count++; return "soc2 (lapsed)"; } },
  });
  const session = createRouterSession(options);
  const response = await session.fetch("http://127.0.0.1/v1/models", { method: "GET" });
  assert.equal(response.status, 200);
  assert.equal(asked.count, 0);
});

test("start re-reads clock after payment commit and rejects expired intent with 408", async () => {
  const slow = fakeChain(() => Effect.promise(() => sleep(250)));
  const { service, calls } = metered(slow.payments);
  const expired = await startRequest(service, 0n, "10", 150).sent;
  assert.equal(expired.status, 408);
  assert.equal(expired.headers.get(CUMULATIVE_HEADER), "5");
  assert.equal(calls.infer, 0);
});
