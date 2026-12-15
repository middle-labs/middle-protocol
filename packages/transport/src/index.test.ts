import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createAttestedFetch, loadNativeTransport, probeAttestedEndpoint, validateEvidence, type AttestationEvidence, type AttestedEndpoint } from "./index.js";

const address = "11111111111111111111111111111111";
const config: AttestedEndpoint = {
  endpoint: "https://provider.example:8443",
  network: address,
  program: address,
  provider: address,
  manifestHash: "ab".repeat(32),
  pcr0: "bc".repeat(48),
  pcr3: "cd".repeat(48),
};

test("binds the attested fetch to its approved HTTPS origin", async () => {
  assert.throws(() => createAttestedFetch({ ...config, endpoint: "http://provider.example:8443" }));
  assert.throws(() => createAttestedFetch({ ...config, pcr0: "0".repeat(96) }));
  assert.throws(() => createAttestedFetch({ ...config, manifestHash: "00".repeat(32) }), TypeError);
  await assert.rejects(() => probeAttestedEndpoint({ ...config, manifestHash: "00".repeat(32) }), TypeError);
  assert.throws(() => createAttestedFetch({ ...config, endpoint: "https://provider.example:8443/v1" }));
  const fetch = createAttestedFetch(config);
  await assert.rejects(fetch("https://different.example:8443/v1/responses"), /approved attested endpoint/);
  await assert.rejects(fetch("https://provider.example:8443/v1/responses", { method: "PUT" }),
    /approved attested endpoint/);
});

test("keeps probe metadata apart from the streamed response and rejects redirects", async () => {
  const path = await mkdtemp(join(tmpdir(), "untethered-http-"));
  try {
    const helperPath = join(path, "helper.mjs");
    await writeFile(helperPath, String.raw`
import assert from "node:assert/strict";

if (process.argv.includes("--probe")) {
  console.log(JSON.stringify({ evidenceHash: "ab".repeat(32), timestampMs: 123 }));
} else {
  let body = "";
  for await (const chunk of process.stdin) body += chunk;
  const request = JSON.parse(body);
  const redirect = request.path.endsWith("redirect");
  assert.equal(request.method, "POST");
  assert.equal(Buffer.from(request.body, "base64").toString(), "private request");
  assert.equal(request.headers.some(([name]) => name === "proxy-authorization"), false);
  console.log(JSON.stringify({
    status: redirect ? 302 : 200,
    headers: [["content-type", "text/event-stream"]],
  }));
  process.stdout.write("data: encrypted response\n\n");
}
`);
    const hidden = { ...config, helperPath, python: process.execPath };
    assert.deepEqual(await probeAttestedEndpoint(hidden), { evidenceHash: "ab".repeat(32), timestampMs: 123 });
    const fetch = createAttestedFetch(hidden);
    const response = await fetch(config.endpoint + "/v1/responses", {
      method: "POST",
      body: "private request",
      headers: { "proxy-authorization": "ignored" },
    });
    assert.equal(response.headers.get("content-type"), "text/event-stream");
    assert.equal(await response.text(), "data: encrypted response\n\n");
    await assert.rejects(fetch(config.endpoint + "/v1/redirect", { method: "POST", body: "private request" }),
      /Attested HTTPS transport failed/);
  } finally {
    await rm(path, { recursive: true, force: true });
  }
});

test("native Rust N-API transport addon loads in-process and matches canonical manifest hashing", () => {
  const native = loadNativeTransport();
  assert.ok(native, "expected native untethered_transport.node addon to load");
  const manifest = {
    version: 3,
    provider: address,
    endpoint: "https://INFERENCE.example:443/",
    model: "model-1",
    prices: { input: "2500000", output: "10000000", cacheRead: "1250000", cacheWrite: "3750000" },
    minimumCharge: "50",
    privacy: { tier: "zde", policyHash: "23".repeat(32) },
  };
  const expected = createHash("sha256").update(JSON.stringify([
    "untethered-provider-v3",
    address,
    "https://inference.example",
    "model-1",
    ["2500000", "10000000", "1250000", "3750000"],
    "50",
    ["zde", "23".repeat(32)],
  ])).digest("hex");
  assert.equal(native.hashManifest(JSON.stringify(manifest)), expected);
});

test("surfaces enriched Nitro attestation evidence via probe and onAttestation callback", async () => {
  const path = await mkdtemp(join(tmpdir(), "untethered-http-evidence-"));
  const quoteSha256 = "12".repeat(32);
  const tlsPeerKeySha256 = "34".repeat(32);
  const pcr0 = "bc".repeat(48);
  const pcr3 = "cd".repeat(48);
  const quoteBase64 = Buffer.from("synthetic-cose-quote").toString("base64");
  const expectedEvidence: AttestationEvidence = {
    evidenceHash: quoteSha256,
    timestampMs: 1_796_000_000_000,
    quoteSha256,
    tlsPeerKeySha256,
    pcr0,
    pcr3,
    quoteBase64,
  };

  try {
    const helperPath = join(path, "helper.mjs");
    await writeFile(helperPath, `
if (process.argv.includes("--probe")) {
  console.log(JSON.stringify(${JSON.stringify(expectedEvidence)}));
} else {
  for await (const _ of process.stdin) {}
  console.log(JSON.stringify({
    status: 200,
    headers: [["content-type", "application/json"]],
    evidence: ${JSON.stringify(expectedEvidence)},
  }));
  process.stdout.write(JSON.stringify({ ok: true }));
}
`);
    const hidden = { ...config, helperPath, python: process.execPath };
    assert.deepEqual(await probeAttestedEndpoint(hidden), expectedEvidence);

    let captured: AttestationEvidence | undefined;
    const fetch = createAttestedFetch(hidden, {
      onAttestation(evidence) {
        captured = evidence;
      },
    });
    const response = await fetch(config.endpoint + "/v1/responses", {
      method: "POST",
      body: "hello",
    });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), JSON.stringify({ ok: true }));
    assert.deepEqual(captured, expectedEvidence);

    // Malformed evidence validation checks
    assert.equal(validateEvidence({ evidenceHash: "00".repeat(32), timestampMs: 123 }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, quoteSha256: "00".repeat(32) }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, tlsPeerKeySha256: "not-hex" }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, pcr0: "00".repeat(48) }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, quoteBase64: "not valid base64!" }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, configRepo: "invalid-repo" }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, configRepo: "owner/.." }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, configRepo: "owner/." }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, configRepo: "../repo" }), null);
    assert.equal(validateEvidence({ ...expectedEvidence, configRepo: "./repo" }), null);
    assert.equal(
      validateEvidence({ ...expectedEvidence, configRepo: "untethered-router/zdr-config" })?.configRepo,
      "untethered-router/zdr-config",
    );
  } finally {
    await rm(path, { recursive: true, force: true });
  }
});

test("accepts 5 MiB attested request bodies and rejects bodies above 8 MiB + 64 KiB", async () => {
  const path = await mkdtemp(join(tmpdir(), "untethered-http-size-"));
  try {
    const helperPath = join(path, "helper.mjs");
    await writeFile(helperPath, String.raw`
let body = "";
for await (const chunk of process.stdin) body += chunk;
const request = JSON.parse(body);
const decoded = Buffer.from(request.body, "base64");
console.log(JSON.stringify({
  status: 200,
  headers: [["content-type", "application/json"]],
}));
process.stdout.write(JSON.stringify({ length: decoded.byteLength }));
`);
    const hidden = { ...config, helperPath, python: process.execPath };
    const fetch = createAttestedFetch(hidden);
    const fiveMib = 5 * 1024 * 1024;
    const ok = await fetch(config.endpoint + "/v1/router/start", {
      method: "POST",
      body: Buffer.alloc(fiveMib, 0x61),
    });
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { length: fiveMib });

    const oversized = 8 * 1024 * 1024 + 64 * 1024 + 1;
    await assert.rejects(
      fetch(config.endpoint + "/v1/router/start", {
        method: "POST",
        body: Buffer.alloc(oversized, 0x61),
      }),
      /Attested request body exceeds maximum size/,
    );
  } finally {
    await rm(path, { recursive: true, force: true });
  }
});
