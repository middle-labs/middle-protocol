import assert from "node:assert/strict";
import { test } from "node:test";
import { createTrustGate } from "./chain.js";

const granted = { labels: [{ name: "soc2", current: true, lapsed: false, voided: false, expiresAt: 10_000_000_000n }] };

test("caches a verdict for 30 seconds then reads again", async () => {
  let now = 0;
  let reads = 0;
  const gate = createTrustGate(async () => { reads++; return granted; }, ["soc2"], () => now);
  assert.equal(await gate.check(), undefined);
  now = 29_999;
  assert.equal(await gate.check(), undefined);
  assert.equal(reads, 1);
  now = 30_000;
  assert.equal(await gate.check(), undefined);
  assert.equal(reads, 2);
});

test("shares one read between concurrent checks", async () => {
  let reads = 0;
  let release!: () => void;
  const open = new Promise<void>((resolve) => { release = resolve; });
  const gate = createTrustGate(async () => { reads++; await open; return granted; }, ["soc2"], () => 0);
  const first = gate.check();
  const second = gate.check();
  release();
  assert.deepEqual(await Promise.all([first, second]), [undefined, undefined]);
  assert.equal(reads, 1);
});

test("fails closed and does not cache a failure", async () => {
  let reads = 0;
  const gate = createTrustGate(async () => {
    reads++;
    if (reads === 1) throw new Error("rpc down");
    return granted;
  }, ["soc2"], () => 0);
  assert.equal(await gate.check(), "Provider labels could not be read");
  assert.equal(await gate.check(), undefined);
  assert.equal(reads, 2);
});

test("names each unmet label", async () => {
  const labels = [{ name: "soc2", current: false, lapsed: true, voided: false, expiresAt: 1n }];
  const gate = createTrustGate(async () => ({ labels }), ["soc2", "iso27001"], () => 1_000_000);
  const refusal = await gate.check();
  assert.match(refusal ?? "", /soc2 \(lapsed\)/);
  assert.match(refusal ?? "", /iso27001 \(not-granted\)/);
});
