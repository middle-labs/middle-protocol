import assert from "node:assert/strict";
import { test } from "node:test";
import { Effect } from "effect";
import type { SignedIntent, Voucher } from "@untethered-router/client";
import { createPaymentHandler, connectPaymentService } from "./payment-http.js";
import { PaymentRefused, PaymentUnavailable, type PaymentAuthorizer } from "./service.js";

const token = "t".repeat(32);
const signature = Buffer.alloc(64, 23).toString("base64");
const address = "11111111111111111111111111111111";
const intent: SignedIntent = {
  network: address, program: address, channel: address, manifestHash: "ab".repeat(32),
  nonce: "00000000-0000-4000-8000-000000000001", path: "/v1/messages", baseline: "0", maxCharge: "10",
  expiresAt: Date.now() + 60_000, signature,
};
const voucher: Voucher = { cumulativeUnits: "5", signature };

function commitRequest(path: string, body: unknown, authorization = `Bearer ${token}`) {
  return new Request(`http://127.0.0.1${path}`, {
    method: "POST", headers: { authorization, "content-type": "application/json" }, body: JSON.stringify(body),
  });
}

test("commit keeps its exact keys and answers 204, 409 with the recorded position and 402, and reserve is gone", async (t) => {
  const seen: { amount: bigint; voucher: Voucher }[] = [];
  let decide: () => Effect.Effect<void, PaymentRefused | PaymentUnavailable> = () => Effect.void;
  const handler = createPaymentHandler({
    commit(_intent, amount, received) {
      return Effect.gen(function* () { seen.push({ amount, voucher: received }); yield* decide(); });
    },
  }, token);
  const body = { intent, amount: "5", voucher };

  const accepted = await Effect.runPromise(handler(commitRequest("/commit", body), () => {}));
  assert.equal(accepted.status, 204);
  assert.deepEqual(seen, [{ amount: 5n, voucher }]);

  decide = () => Effect.fail(new PaymentRefused(7n));
  const behind = await Effect.runPromise(handler(commitRequest("/commit", body), () => {}));
  assert.equal(behind.status, 409);
  assert.deepEqual(await behind.json(), { recorded: "7" });

  for (const refusal of [new PaymentRefused(), new PaymentUnavailable()]) {
    decide = () => Effect.fail(refusal);
    const refused = await Effect.runPromise(handler(commitRequest("/commit", body), () => {}));
    assert.equal(refused.status, 402);
    assert.equal(await refused.text(), "");
  }

  assert.equal((await Effect.runPromise(handler(commitRequest("/reserve", { intent }), () => {}))).status, 404);
  assert.equal((await Effect.runPromise(handler(commitRequest("/commit", { intent, amount: "5" }), () => {}))).status, 400);
  assert.equal((await Effect.runPromise(handler(commitRequest("/commit", body, "Bearer wrong"), () => {}))).status, 401);
  assert.equal(seen.length, 4);

  // The client sends exactly these keys, nothing from the prompt or the answer, and maps the replies back.
  const sent: unknown[] = [];
  let reply: () => Response | Promise<Response> = () => new Response(null, { status: 204 });
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    assert.equal(new URL(request.url).pathname, "/commit");
    sent.push(await request.json());
    return reply();
  });
  const payments: PaymentAuthorizer = connectPaymentService("http://127.0.0.1:5001", token);
  await Effect.runPromise(payments.commit(intent, 5n, voucher));
  assert.deepEqual(Object.keys(sent[0] as object).sort(), ["amount", "intent", "voucher"]);
  assert.equal((sent[0] as { amount: string }).amount, "5");

  reply = () => Response.json({ recorded: "7" }, { status: 409 });
  await assert.rejects(Effect.runPromise(payments.commit(intent, 5n, voucher)), (error: unknown) =>
    error instanceof PaymentRefused && error.recorded === 7n);
  reply = () => new Response(null, { status: 402 });
  await assert.rejects(Effect.runPromise(payments.commit(intent, 5n, voucher)), (error: unknown) =>
    error instanceof PaymentRefused && error.recorded === undefined);
  reply = () => new Response(null, { status: 401 });
  await assert.rejects(Effect.runPromise(payments.commit(intent, 5n, voucher)), (error: unknown) =>
    error instanceof PaymentRefused && error.recorded === undefined);
  reply = () => Promise.reject(new DOMException("timed out", "TimeoutError"));
  await assert.rejects(Effect.runPromise(payments.commit(intent, 5n, voucher)), (error: unknown) => !(error instanceof PaymentRefused));
});
