import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  decodeManifest,
  hashManifest,
  TRUST_RECEIPT_HEADER,
  TRUST_RECEIPT_TEE_QUOTE_HEADER,
  verifyTrustReceiptV1,
} from "@untethered-router/protocol";
import { createCertificationsReader, toActiveCertifications } from "./chain.js";
import {
  buildBridgeTrustReceipt,
  parseReceiptConfigFromEnv,
  ReceiptLogSink,
  withBridgeReceiptHeaders,
} from "./receipt.js";

const program = "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP";
const provider = "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM";
const evidenceHash = "bb".repeat(32);

test("parseReceiptConfigFromEnv enforces defaults and rejects R2/malformed values", () => {
  const defaults = parseReceiptConfigFromEnv({});
  assert.equal(defaults.paymentMode, "direct-channel");
  assert.equal(defaults.network, "devnet");
  assert.equal(defaults.zdrCanaryImageDigest, undefined);
  assert.equal(defaults.receiptLogPath, undefined);

  const custom = parseReceiptConfigFromEnv({
    ROUTER_PAYMENT_MODE: "ephemeral-rings-channel",
    ROUTER_NETWORK: "testnet-eu_1",
    ROUTER_ZDR_CANARY_DIGEST: `sha256:${"ab".repeat(32)}`,
    ROUTER_RECEIPT_LOG: "/var/log/receipts.jsonl",
  });
  assert.equal(custom.paymentMode, "ephemeral-rings-channel");
  assert.equal(custom.network, "testnet-eu_1");
  assert.equal(custom.zdrCanaryImageDigest, `sha256:${"ab".repeat(32)}`);
  assert.equal(custom.receiptLogPath, "/var/log/receipts.jsonl");

  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_PAYMENT_MODE: "bogus" }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_NETWORK: "solana-devnet" }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_NETWORK: "on-chain" }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_NETWORK: "on chain" }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_NETWORK: "" }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_ZDR_CANARY_DIGEST: "00".repeat(32) }));
  assert.throws(() => parseReceiptConfigFromEnv({ ROUTER_ZDR_CANARY_DIGEST: "sha256:bad" }));
});

test("toActiveCertifications filters expired, lapsed, voided, and zero-hash grants", () => {
  const now = 1_796_000_000;
  const certs = toActiveCertifications(
    [
      {
        name: "zdrcanary",
        expiresAt: BigInt(now + 3600),
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "cc".repeat(32),
      },
      {
        name: "expired",
        expiresAt: BigInt(now - 10),
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "dd".repeat(32),
      },
      {
        name: "voided",
        expiresAt: BigInt(now + 3600),
        current: false,
        lapsed: false,
        voided: true,
        evidenceHash: "ee".repeat(32),
      },
      {
        name: "zerohash",
        expiresAt: BigInt(now + 3600),
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "00".repeat(32),
      },
      {
        name: "u64max",
        expiresAt: 18446744073709551615n,
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "ff".repeat(32),
      },
      {
        name: "unsafemax",
        expiresAt: BigInt(Number.MAX_SAFE_INTEGER) + 1n,
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "aa".repeat(32),
      },
    ],
    now,
  );
  assert.deepEqual(certs, [
    { label: "zdrcanary", expiresAt: now + 3600, evidenceHash: "cc".repeat(32) },
  ]);
});

test("createCertificationsReader filters expired fallback certs on RPC failure and does not extend cache TTL", async () => {
  let nowMs = 1_796_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  let calls = 0;
  let shouldFail = true;
  const read = async () => {
    calls += 1;
    if (shouldFail) throw new Error("rpc outage");
    return {
      labels: [
        {
          name: "zdepolicy",
          expiresAt: BigInt(nowSec + 120),
          current: true,
          lapsed: false,
          voided: false,
          evidenceHash: "ee".repeat(32),
        },
      ],
    };
  };

  const reader = createCertificationsReader(
    read,
    [
      {
        name: "shortlived",
        expiresAt: BigInt(nowSec + 10),
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "aa".repeat(32),
      },
      {
        name: "longer",
        expiresAt: BigInt(nowSec + 60),
        current: true,
        lapsed: false,
        voided: false,
        evidenceHash: "bb".repeat(32),
      },
    ],
    () => nowMs,
  );

  // Within capped TTL (< 10s), both are active and no RPC call is made.
  assert.equal((await reader()).length, 2);
  assert.equal(calls, 0);

  // Advance 11s: shortlived expired, cache invalidated early, RPC fails -> only longer remains.
  nowMs += 11_000;
  const fallback = await reader();
  assert.equal(calls, 1);
  assert.deepEqual(fallback, [
    { label: "longer", expiresAt: nowSec + 60, evidenceHash: "bb".repeat(32) },
  ]);

  // Next call immediately after failure must NOT be pinned to a 30s error cache.
  shouldFail = false;
  const recovered = await reader();
  assert.equal(calls, 2);
  assert.deepEqual(recovered, [
    { label: "zdepolicy", expiresAt: nowSec + 120, evidenceHash: "ee".repeat(32) },
  ]);
});

test("buildBridgeTrustReceipt emits valid TrustReceiptV1 across ZDE, Tinfoil, and Nitro and strips spoofed headers", () => {
  const config = parseReceiptConfigFromEnv({
    ROUTER_PAYMENT_MODE: "hosted-credit",
    ROUTER_NETWORK: "devnet",
    ROUTER_ZDR_CANARY_DIGEST: `sha256:${"ab".repeat(32)}`,
  });

  // 1. ZDE
  const zdeManifest = decodeManifest({
    version: 3,
    provider,
    endpoint: "https://zde.provider.example",
    model: "deepseek-v4.1-flash",
    prices: { input: "1000", output: "2000", cacheRead: "0", cacheWrite: "0" },
    minimumCharge: "200",
    privacy: { tier: "zde", policyHash: "21".repeat(32) },
  });
  const zdeHash = hashManifest(zdeManifest).toString("hex");
  const zdeBuilt = buildBridgeTrustReceipt({
    manifest: zdeManifest,
    callEvidence: {
      path: "/v1/chat/completions",
      costUnits: 200n,
      cumulativeUnits: 200n,
      manifestHash: zdeHash,
      provider,
      program,
    },
    providerEvidenceHash: evidenceHash,
    certifications: [{ label: "zdrcanary", expiresAt: 1_796_100_000, evidenceHash: "cc".repeat(32) }],
    config,
  });
  assert.equal(zdeBuilt.ok, true);
  if (zdeBuilt.ok) {
    assert.equal(zdeBuilt.teeQuoteHeaderValue, undefined);
    const decoded = JSON.parse(Buffer.from(zdeBuilt.headerValue, "base64url").toString("utf8"));
    const verification = verifyTrustReceiptV1(decoded);
    assert.equal(verification.valid, true);
    assert.equal(verification.tier, "zde");
    assert.equal(verification.claims?.hardwareAttested, false);
    assert.equal(verification.claims?.paymentMode, "hosted-credit");
    assert.equal(verification.claims?.certificationCount, 1);

    const upstream = new Response("ok", {
      status: 200,
      headers: {
        [TRUST_RECEIPT_HEADER]: "upstream-spoof",
        [TRUST_RECEIPT_TEE_QUOTE_HEADER]: "upstream-quote-spoof",
      },
    });
    const sanitized = withBridgeReceiptHeaders(upstream, zdeBuilt.headerValue, zdeBuilt.teeQuoteHeaderValue);
    assert.equal(sanitized.headers.get(TRUST_RECEIPT_HEADER), zdeBuilt.headerValue);
    assert.equal(sanitized.headers.get(TRUST_RECEIPT_TEE_QUOTE_HEADER), null);
  }

  // 2. Tinfoil (with quote & fail-closed when missing)
  const tinfoilManifest = decodeManifest({
    version: 3,
    provider,
    endpoint: "https://tinfoil.provider.example",
    model: "llama-3.3-70b",
    prices: { input: "1000", output: "2000", cacheRead: "0", cacheWrite: "0" },
    minimumCharge: "1000",
    privacy: {
      tier: "attested-e2ee",
      backend: "tinfoil",
      configRepo: "untethered-router/zdr-config",
      releaseDigest: "45".repeat(32),
    },
  });
  const tinfoilHash = hashManifest(tinfoilManifest).toString("hex");
  const missingTinfoil = buildBridgeTrustReceipt({
    manifest: tinfoilManifest,
    callEvidence: {
      path: "/v1/responses",
      costUnits: 1000n,
      cumulativeUnits: 1000n,
      manifestHash: tinfoilHash,
      provider,
      program,
    },
    providerEvidenceHash: evidenceHash,
    certifications: [],
    config,
  });
  assert.deepEqual(missingTinfoil, { ok: false, failClosed: true });

  const quoteB64 = Buffer.from(JSON.stringify({ format: "sev-snp", body: "AQID" })).toString("base64");
  const tinfoilBuilt = buildBridgeTrustReceipt({
    manifest: tinfoilManifest,
    callEvidence: {
      path: "/v1/responses",
      costUnits: 1500n,
      cumulativeUnits: 1500n,
      manifestHash: tinfoilHash,
      provider,
      program,
      attestation: {
        evidenceHash: "55".repeat(32),
        timestampMs: 1_796_000_000_000,
        quoteSha256: "66".repeat(32),
        tlsPeerKeySha256: "77".repeat(32),
        releaseDigest: "45".repeat(32),
        configRepo: "untethered-router/zdr-config",
        quoteBase64: quoteB64,
      },
    },
    providerEvidenceHash: evidenceHash,
    certifications: [],
    config,
  });
  assert.equal(tinfoilBuilt.ok, true);
  if (tinfoilBuilt.ok) {
    assert.equal(tinfoilBuilt.teeQuoteHeaderValue, quoteB64);
    const verification = verifyTrustReceiptV1(tinfoilBuilt.receipt);
    assert.equal(verification.valid, true);
    assert.equal(verification.tier, "attested-e2ee:tinfoil");
    assert.equal(verification.claims?.hardwareAttested, true);
  }

  // 3. Nitro
  const nitroManifest = decodeManifest({
    version: 3,
    provider,
    endpoint: "https://nitro.provider.example",
    model: "nitro-chat",
    prices: { input: "1000", output: "2000", cacheRead: "0", cacheWrite: "0" },
    minimumCharge: "500",
    privacy: { tier: "attested-e2ee", pcr0: "17".repeat(48), pcr3: "18".repeat(48) },
  });
  const nitroHash = hashManifest(nitroManifest).toString("hex");
  const nitroBuilt = buildBridgeTrustReceipt({
    manifest: nitroManifest,
    callEvidence: {
      path: "/v1/messages",
      costUnits: 500n,
      cumulativeUnits: 500n,
      manifestHash: nitroHash,
      provider,
      program,
      attestation: {
        evidenceHash: "88".repeat(32),
        timestampMs: 1_796_000_000_000,
        quoteSha256: "88".repeat(32),
        tlsPeerKeySha256: "99".repeat(32),
        pcr0: "17".repeat(48),
        pcr3: "18".repeat(48),
        quoteBase64: "AQID",
      },
    },
    providerEvidenceHash: evidenceHash,
    certifications: [],
    config,
  });
  assert.equal(nitroBuilt.ok, true);
  if (nitroBuilt.ok) {
    assert.equal(nitroBuilt.teeQuoteHeaderValue, "AQID");
    assert.equal(verifyTrustReceiptV1(nitroBuilt.receipt).tier, "attested-e2ee:nitro");
  }

  // 4. Proximus TEE
  const proximusManifest = decodeManifest({
    version: 3,
    provider,
    endpoint: "https://gpu-01.proximus.sh",
    model: "proxy-v4.1-flash",
    prices: { input: "1000", output: "2000", cacheRead: "0", cacheWrite: "0" },
    minimumCharge: "1000",
    privacy: {
      tier: "attested-e2ee",
      backend: "proximus",
      cpu: "sev-snp",
      measurement: "ab".repeat(48),
      imageDigest: `sha256:${"11".repeat(32)}`,
      manifestSha256: "22".repeat(32),
      tlsSpkiSha256: "33".repeat(32),
      verifierEd25519: "44".repeat(32),
    },
  });
  const proximusHash = hashManifest(proximusManifest).toString("hex");
  const missingProximus = buildBridgeTrustReceipt({
    manifest: proximusManifest,
    callEvidence: {
      path: "/v1/chat/completions",
      costUnits: 1000n,
      cumulativeUnits: 1000n,
      manifestHash: proximusHash,
      provider,
      program,
    },
    providerEvidenceHash: evidenceHash,
    certifications: [],
    config,
  });
  assert.deepEqual(missingProximus, { ok: false, failClosed: true });

  const proximusBuilt = buildBridgeTrustReceipt({
    manifest: proximusManifest,
    callEvidence: {
      path: "/v1/chat/completions",
      costUnits: 1000n,
      cumulativeUnits: 1000n,
      manifestHash: proximusHash,
      provider,
      program,
      attestation: {
        evidenceHash: "55".repeat(32),
        timestampMs: 1_796_000_000_000,
        quoteSha256: "66".repeat(32),
        gpuEvidenceSha256: "77".repeat(32),
        tlsPeerKeySha256: "33".repeat(32),
        cpu: "sev-snp",
        measurement: "ab".repeat(48),
        imageDigest: `sha256:${"11".repeat(32)}`,
        manifestSha256: "22".repeat(32),
        verifierEd25519: "44".repeat(32),
        quoteBase64: "AQID",
      },
    },
    providerEvidenceHash: evidenceHash,
    certifications: [],
    config,
  });
  assert.equal(proximusBuilt.ok, true);
  if (proximusBuilt.ok) {
    assert.equal(proximusBuilt.teeQuoteHeaderValue, "AQID");
    const verification = verifyTrustReceiptV1(proximusBuilt.receipt);
    assert.equal(verification.valid, true);
    assert.equal(verification.tier, "attested-e2ee:proximus");
    assert.equal(verification.claims?.hardwareAttested, true);
  }
});

test("ReceiptLogSink enforces 0600 permissions, appends JSONL sequentially, rejects symlinks, and warns safely on failure", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "untethered-api-receipt-"));
  try {
    const logPath = join(dir, "receipts.jsonl");
    const sink = new ReceiptLogSink(logPath);
    await sink.ensureReady();
    await sink.appendLine('{"line":1}');
    await sink.appendLine('{"line":2}');

    const st = await stat(logPath);
    assert.equal(st.mode & 0o777, 0o600);
    const lines = (await readFile(logPath, "utf8")).trim().split("\n");
    assert.deepEqual(lines, ['{"line":1}', '{"line":2}']);

    const target = join(dir, "target.txt");
    await writeFile(target, "untouched\n", { mode: 0o600 });
    const link = join(dir, "symlink.jsonl");
    await symlink(target, link);
    const symlinkSink = new ReceiptLogSink(link);
    await assert.rejects(() => symlinkSink.ensureReady(), /symlink/);
    assert.equal(await readFile(target, "utf8"), "untouched\n");

    const warnings: string[] = [];
    t.mock.method(console, "warn", (msg: string) => {
      warnings.push(msg);
    });
    const badSink = new ReceiptLogSink(join(dir, "missing-dir", "receipts.jsonl"));
    await badSink.appendLine('{"canary":"canary-prompt-0000"}');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /failed to append trust receipt log/i);
    assert.equal(warnings[0].includes("canary-prompt-0000"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
