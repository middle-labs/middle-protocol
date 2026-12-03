import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  CUMULATIVE_HEADER,
  decodeManifest,
  hashManifest,
  TRUST_RECEIPT_HEADER,
  TRUST_RECEIPT_TEE_QUOTE_HEADER,
} from "@untethered-router/protocol";
import { createRouterSession, type RouterCallEvidence } from "./index.js";

const addr = "11111111111111111111111111111111";
const manifest = decodeManifest({
  version: 3,
  provider: addr,
  endpoint: "https://provider.example",
  model: "local-chat",
  prices: { input: "1000000", output: "2000000", cacheRead: "0", cacheWrite: "0" },
  minimumCharge: "5",
  privacy: { tier: "zde", policyHash: "12".repeat(32) },
});
const manifestHash = hashManifest(manifest).toString("hex");

function testWallet() {
  return {
    async signIntent() {
      return Buffer.alloc(64, 1);
    },
    async signVoucher() {
      return Buffer.alloc(64, 2);
    },
  };
}

test("onCallComplete and lastCallEvidence record 1-phase and 2-phase deltas and strip upstream receipt headers", async (t) => {
  let phase = 0;
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === "/v1/models") {
      return new Response(JSON.stringify({ data: [] }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          [TRUST_RECEIPT_HEADER]: "spoof-models",
          [TRUST_RECEIPT_TEE_QUOTE_HEADER]: "spoof-quote-models",
        },
      });
    }
    if (url.pathname === "/v1/router/start" && phase === 0) {
      phase = 1;
      return new Response(JSON.stringify({ id: "msg-1" }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          [CUMULATIVE_HEADER]: "15",
          [TRUST_RECEIPT_HEADER]: "spoof-1phase",
          [TRUST_RECEIPT_TEE_QUOTE_HEADER]: "spoof-quote-1phase",
        },
      });
    }
    if (url.pathname === "/v1/router/start" && phase === 1) {
      return new Response(
        JSON.stringify({ charge: "12", usage: { input: 2, output: 5, cacheRead: 0, cacheWrite: 0 } }),
        {
          status: 202,
          headers: { [CUMULATIVE_HEADER]: "20" },
        },
      );
    }
    if (url.pathname === "/v1/router/release") {
      return new Response(JSON.stringify({ id: "msg-2" }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          [CUMULATIVE_HEADER]: "27",
          [TRUST_RECEIPT_HEADER]: "spoof-2phase",
        },
      });
    }
    return new Response("unexpected", { status: 500 });
  });

  const events: RouterCallEvidence[] = [];
  const session = createRouterSession({
    manifest,
    tier: "zde",
    network: addr,
    program: addr,
    channel: addr,
    manifestHash,
    startingCumulativeUnits: 10n,
    maxChargeUnits: 50n,
    wallet: testWallet(),
    onCallComplete(ev) {
      events.push(ev);
    },
  });

  assert.equal(session.lastCallEvidence(), undefined);

  // Non-paid /v1/models strips spoofed headers and does not emit call evidence
  const modelsResp = await session.fetch("http://127.0.0.1/v1/models", { method: "GET" });
  assert.equal(modelsResp.status, 200);
  assert.equal(modelsResp.headers.get(TRUST_RECEIPT_HEADER), null);
  assert.equal(modelsResp.headers.get(TRUST_RECEIPT_TEE_QUOTE_HEADER), null);
  assert.equal(events.length, 0);

  // 1-phase paid call (baseline=10, recorded=15 -> costUnits=5)
  const r1 = await session.fetch("http://127.0.0.1/v1/messages", {
    method: "POST",
    body: JSON.stringify({ model: "local-chat", max_tokens: 10, messages: [] }),
  });
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get(TRUST_RECEIPT_HEADER), null);
  assert.equal(r1.headers.get(TRUST_RECEIPT_TEE_QUOTE_HEADER), null);
  assert.equal(events.length, 1);
  assert.deepEqual(events[0], {
    path: "/v1/messages",
    costUnits: 5n,
    cumulativeUnits: 15n,
    manifestHash,
    provider: addr,
    program: addr,
  });
  assert.deepEqual(session.lastCallEvidence(), events[0]);

  // 2-phase paid call (baseline=15, quote=12, final=27 -> costUnits=12)
  const r2 = await session.fetch("http://127.0.0.1/v1/responses", {
    method: "POST",
    body: JSON.stringify({ model: "local-chat", max_output_tokens: 10, input: "hi" }),
  });
  assert.equal(r2.status, 200);
  assert.equal(r2.headers.get(TRUST_RECEIPT_HEADER), null);
  assert.equal(events.length, 2);
  assert.deepEqual(events[1], {
    path: "/v1/responses",
    costUnits: 12n,
    cumulativeUnits: 27n,
    manifestHash,
    provider: addr,
    program: addr,
  });
  assert.deepEqual(session.lastCallEvidence(), events[1]);
});

test("failed or halted calls do not trigger onCallComplete", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response("upstream down", { status: 503 }));
  const events: RouterCallEvidence[] = [];
  const session = createRouterSession({
    manifest,
    tier: "zde",
    network: addr,
    program: addr,
    channel: addr,
    manifestHash,
    startingCumulativeUnits: 0n,
    maxChargeUnits: 20n,
    wallet: testWallet(),
    onCallComplete(ev) {
      events.push(ev);
    },
  });
  const resp = await session.fetch("http://127.0.0.1/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "local-chat", messages: [] }),
  });
  assert.equal(resp.status, 503);
  assert.equal(events.length, 0);
  assert.equal(session.lastCallEvidence(), undefined);
});

test("subsequent failing paid call clears stale lastCallEvidence", async (t) => {
  let callIndex = 0;
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === "/v1/router/start" && callIndex === 0) {
      callIndex = 1;
      return new Response(JSON.stringify({ id: "msg-ok" }), {
        status: 200,
        headers: { "content-type": "application/json", [CUMULATIVE_HEADER]: "5" },
      });
    }
    return new Response("upstream error", { status: 500 });
  });

  const session = createRouterSession({
    manifest,
    tier: "zde",
    network: addr,
    program: addr,
    channel: addr,
    manifestHash,
    startingCumulativeUnits: 0n,
    maxChargeUnits: 20n,
    wallet: testWallet(),
  });

  const okResp = await session.fetch("http://127.0.0.1/v1/messages", {
    method: "POST",
    body: JSON.stringify({ model: "local-chat", max_tokens: 10, messages: [] }),
  });
  assert.equal(okResp.status, 200);
  assert.equal(session.lastCallEvidence()?.costUnits, 5n);

  const errResp = await session.fetch("http://127.0.0.1/v1/messages", {
    method: "POST",
    body: JSON.stringify({ model: "local-chat", max_tokens: 10, messages: [] }),
  });
  assert.equal(errResp.status, 500);
  assert.equal(session.lastCallEvidence(), undefined);
});

test("concurrent GET /v1/models and count_tokens do not pollute paid call attestation evidence", async () => {
  const dir = await mkdtemp(join(tmpdir(), "untethered-client-concurrent-"));
  try {
    const helperPath = join(dir, "helper.mjs");
    const markerPath = join(dir, "nonpaid-ran");
    const pcr0 = "bc".repeat(48);
    const pcr3 = "cd".repeat(48);
    const nitroManifest = decodeManifest({
      version: 3,
      provider: addr,
      endpoint: "https://nitro.provider.example",
      model: "nitro-chat",
      prices: { input: "1000000", output: "2000000", cacheRead: "0", cacheWrite: "0" },
      minimumCharge: "5",
      privacy: { tier: "attested-e2ee", pcr0, pcr3 },
    });
    const nitroHash = hashManifest(nitroManifest).toString("hex");

    await writeFile(
      helperPath,
      `import { existsSync, writeFileSync } from "node:fs";
let body = "";
for await (const chunk of process.stdin) body += chunk;
const req = JSON.parse(body);
if (req.path === "/v1/models" || req.path === "/v1/messages/count_tokens") {
  if (req.path === "/v1/messages/count_tokens") {
    writeFileSync(${JSON.stringify(markerPath)}, "1");
  }
  console.log(JSON.stringify({
    status: 200,
    headers: [["content-type", "application/json"]],
    evidence: {
      evidenceHash: "cc".repeat(32),
      timestampMs: 123456,
      quoteSha256: "cc".repeat(32),
      tlsPeerKeySha256: "dd".repeat(32),
      pcr0: ${JSON.stringify(pcr0)},
      pcr3: ${JSON.stringify(pcr3)},
    },
  }));
  process.stdout.write(JSON.stringify({ ok: true }));
} else if (req.path === "/v1/router/start") {
  const deadline = Date.now() + 2000;
  while (!existsSync(${JSON.stringify(markerPath)}) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  console.log(JSON.stringify({
    status: 200,
    headers: [["content-type", "application/json"], [${JSON.stringify(CUMULATIVE_HEADER)}, "5"]],
  }));
  process.stdout.write(JSON.stringify({ id: "paid-without-evidence" }));
} else {
  console.log(JSON.stringify({ status: 500, headers: [] }));
}
`,
    );

    const events: RouterCallEvidence[] = [];
    const session = createRouterSession({
      manifest: nitroManifest,
      tier: "attested-e2ee",
      network: addr,
      program: addr,
      channel: addr,
      manifestHash: nitroHash,
      startingCumulativeUnits: 0n,
      maxChargeUnits: 20n,
      wallet: testWallet(),
      python: process.execPath,
      helperPath,
      onCallComplete(ev) {
        events.push(ev);
      },
    });

    const paidPromise = session.fetch("http://127.0.0.1/v1/messages", {
      method: "POST",
      body: JSON.stringify({ model: "nitro-chat", max_tokens: 10, messages: [] }),
    });

    const modelsResp = await session.fetch("http://127.0.0.1/v1/models", { method: "GET" });
    assert.equal(modelsResp.status, 200);
    const countResp = await session.fetch("http://127.0.0.1/v1/messages/count_tokens", {
      method: "POST",
      body: JSON.stringify({ model: "nitro-chat", messages: [] }),
    });
    assert.equal(countResp.status, 200);

    const paidResp = await paidPromise;
    assert.equal(paidResp.status, 200);
    assert.equal(events.length, 1);
    assert.equal(events[0].attestation, undefined);
    assert.equal(session.lastCallEvidence()?.attestation, undefined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
