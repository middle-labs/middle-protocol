import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  PROXIMUS_TEE_VERSION_V1,
  TRUST_RECEIPT_FORBIDDEN_TERMS,
  bucketTimestamp5m,
  chargeFor,
  decodeManifest,
  decodeQuote,
  decodeTrustReceiptV1,
  encodeQuote,
  hashManifest,
  isValidTimestampBucket5m,
  normalizeAnthropicUsage,
  normalizeOpenAiUsage,
  parseTrustReceiptV1,
  priceUsage,
  proximusAdmissionHash,
  verifyProximusTeeReceipt,
  verifyTrustReceiptV1,
  verifyTrustReceiptV1Json,
  zdeAdmissionHash,
} from "./index.js";

const prices = { input: "2500000", output: "10000000", cacheRead: "1250000", cacheWrite: "3750000" };
const usage = { input: 10, output: 4, cacheRead: 5, cacheWrite: 2 };
const route = {
  version: 3,
  provider: "11111111111111111111111111111111",
  endpoint: "https://inference.example",
  model: "model-1",
  prices,
  minimumCharge: "50",
  privacy: { tier: "zde", policyHash: "23".repeat(32) },
};

test("price is computed over disjoint buckets, rounded once, and bounded by u64", () => {
  assert.equal(priceUsage(prices, usage), 79n);
  assert.equal(priceUsage({ input: "1", output: "1", cacheRead: "1", cacheWrite: "1" }, usage), 1n);
  assert.throws(() => priceUsage(prices, { ...usage, output: -1 }));
  assert.throws(() => priceUsage(prices, { ...usage, input: Number.MAX_SAFE_INTEGER }));
  assert.throws(() => priceUsage({ ...prices, input: "18446744073709551615" }, { ...usage, input: 2_000_000 }));
});

test("charge is the larger of the minimum and the metered price", () => {
  const terms = (minimumCharge: string) => ({ prices, minimumCharge });
  assert.equal(chargeFor(terms("100"), usage), 100n);
  assert.equal(chargeFor(terms("79"), usage), 79n);
  assert.equal(chargeFor(terms("50"), usage), 79n);
  const empty = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
  assert.equal(chargeFor(terms("1"), empty), 1n);
  const free = { input: "0", output: "0", cacheRead: "0", cacheWrite: "0" };
  assert.equal(chargeFor({ prices: free, minimumCharge: "7" }, usage), 7n);
  assert.throws(() => chargeFor(terms("50"), { ...usage, output: -1 }));
});

test("a quote keeps exactly its usage and charge", () => {
  const quote = { usage: { ...usage, output: 9 }, charge: 123n };
  assert.deepEqual(encodeQuote({ ...quote, usage: { ...quote.usage, extra: 1 } as typeof usage }), {
    usage: quote.usage, charge: "123",
  });
  assert.deepEqual(decodeQuote(encodeQuote(quote)), quote);
  const wire = encodeQuote(quote);
  for (const invalid of [
    null, [], { usage: wire.usage }, { ...wire, extra: true }, { ...wire, charge: 123 }, { ...wire, charge: "0123" },
    { ...wire, usage: { ...usage, extra: 1 } }, { ...wire, usage: { input: 1, output: 1, cacheRead: 0 } },
    { ...wire, usage: { ...usage, output: -1 } }, { ...wire, usage: { ...usage, output: "4" } },
    { ...wire, usage: { ...usage, input: Number.MAX_SAFE_INTEGER } },
  ]) assert.throws(() => decodeQuote(invalid), TypeError);
});

test("OpenAI Responses, Chat Completions and Anthropic normalize usage consistently", () => {
  assert.deepEqual(normalizeOpenAiUsage({
    input_tokens: 17,
    output_tokens: 4,
    input_tokens_details: { cached_tokens: 5, cache_write_tokens: 2 },
  }), usage);
  assert.deepEqual(normalizeOpenAiUsage({
    prompt_tokens: 17,
    completion_tokens: 4,
    prompt_tokens_details: { cached_tokens: 5, cache_write_tokens: 2 },
  }), usage);
  assert.deepEqual(normalizeAnthropicUsage({
    input_tokens: 10,
    output_tokens: 4,
    cache_read_input_tokens: 5,
    cache_creation_input_tokens: 2,
  }), usage);
  assert.throws(() => normalizeOpenAiUsage({
    input_tokens: 1,
    output_tokens: 1,
    input_tokens_details: { cached_tokens: 1, cache_write_tokens: 1 },
  }));
});

test("manifest commitments bind every rate and privacy tier separately from policy admission", () => {
  const input = decodeManifest(route);
  assert.deepEqual(hashManifest(input), hashManifest(decodeManifest({
    ...route, endpoint: "https://INFERENCE.example:443/",
    prices: { output: prices.output, cacheRead: prices.cacheRead, input: prices.input, cacheWrite: prices.cacheWrite },
  })));
  assert.notDeepEqual(hashManifest(input), hashManifest(decodeManifest({
    ...route, prices: { ...prices, cacheWrite: "1" },
  })));
  const attested = decodeManifest({
    ...route, privacy: { tier: "attested-e2ee", pcr0: "17".repeat(48), pcr3: "18".repeat(48) },
  });
  assert.notDeepEqual(hashManifest(attested), hashManifest(input));
  assert.notDeepEqual(zdeAdmissionHash(input), hashManifest(input));
  assert.throws(() => zdeAdmissionHash(attested));
  assert.throws(() => decodeManifest({ ...route, endpoint: "https://inference.example/path" }));
  assert.throws(() => decodeManifest({ ...route, privacy: { ...route.privacy, pcr0: "17".repeat(48) } }));
  assert.throws(() => decodeManifest({
    ...route, privacy: { tier: "attested-e2ee", pcr0: "00".repeat(48), pcr3: "18".repeat(48) },
  }));
});

test("the manifest hash commits to minimumCharge and version 2 is rejected", () => {
  const input = decodeManifest(route);
  const changed = decodeManifest({ ...route, minimumCharge: "51" });
  assert.notDeepEqual(hashManifest(input), hashManifest(changed));
  assert.notDeepEqual(zdeAdmissionHash(input), zdeAdmissionHash(changed));
  const { minimumCharge: _, ...retired } = route;
  assert.throws(() => decodeManifest({ ...retired, version: 2 }), {
    message: "Manifest version 2 is retired: add minimumCharge and set version 3",
  });
  assert.throws(() => decodeManifest({ ...route, version: 2 }), /retired/);
  assert.throws(() => decodeManifest({ ...route, minimumCharge: "0" }), /at least 1/);
  for (const invalid of [undefined, "", "01", "1.5", "-1", "18446744073709551616"]) {
    assert.throws(() => decodeManifest({ ...route, minimumCharge: invalid }));
  }
  assert.throws(() => decodeManifest(retired));
});

test("Tinfoil release pins are part of the channel terms and cannot be mixed with Nitro or ZDE fields", () => {
  const privacy = { tier: "attested-e2ee", backend: "tinfoil", configRepo: "provider/router", releaseDigest: "45".repeat(32) };
  const manifest = decodeManifest({ ...route, privacy });
  for (const changed of [{ configRepo: "other/router" }, { releaseDigest: "46".repeat(32) }]) {
    assert.notDeepEqual(hashManifest(manifest), hashManifest(decodeManifest({ ...route, privacy: { ...privacy, ...changed } })));
  }
  for (const invalid of [{ pcr0: "17".repeat(48) }, { tier: "zde" }, { releaseDigest: "00".repeat(32) }, { configRepo: "owner/.." }]) {
    assert.throws(() => decodeManifest({ ...route, privacy: { ...privacy, ...invalid } }));
  }
});

test("shared cross-language conformance vectors match Rust and Dashboard implementations", () => {
  const fixturePath = new URL("../../../fixtures/protocol-conformance.json", import.meta.url);
  const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as {
    manifests: Array<{
      name: string;
      manifest: unknown;
      expectedManifestHashHex: string;
      expectedZdeAdmissionHashHex?: string;
    }>;
    pricing: Array<{
      name: string;
      prices: { input: string; output: string; cacheRead: string; cacheWrite: string };
      minimumCharge: string;
      usage: { input: number; output: number; cacheRead: number; cacheWrite: number };
      expectedMeteredUnits: string;
      expectedChargeUnits: string;
    }>;
  };

  assert.ok(fixture.manifests.length > 0);
  for (const entry of fixture.manifests) {
    const decoded = decodeManifest(entry.manifest);
    assert.equal(hashManifest(decoded).toString("hex"), entry.expectedManifestHashHex, entry.name);
    if (entry.expectedZdeAdmissionHashHex) {
      assert.equal(zdeAdmissionHash(decoded).toString("hex"), entry.expectedZdeAdmissionHashHex, entry.name);
    }
  }

  assert.ok(fixture.pricing.length > 0);
  for (const entry of fixture.pricing) {
    assert.equal(String(priceUsage(entry.prices, entry.usage)), entry.expectedMeteredUnits, entry.name);
    assert.equal(
      String(chargeFor({ prices: entry.prices, minimumCharge: entry.minimumCharge }, entry.usage)),
      entry.expectedChargeUnits,
      entry.name,
    );
  }
});

test("TrustReceiptV1 timestamp bucketing, conformance vectors, R1/R2 and deterministic expiry", () => {
  const fixturePath = new URL("../../../fixtures/protocol-conformance.json", import.meta.url);
  const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as {
    trustReceipts: {
      timestampBuckets: Array<{
        name: string;
        unixSeconds: number;
        isoInput: string;
        expectedBucket: string;
      }>;
      valid: Array<{
        name: string;
        expectedTier: string;
        expectedHardwareAttested: boolean;
        expectedVerificationLevel: string;
        receipt: unknown;
      }>;
      invalid: Array<{
        name: string;
        reason: string;
        receipt: unknown;
      }>;
    };
  };

  assert.ok(fixture.trustReceipts.timestampBuckets.length > 0);
  for (const entry of fixture.trustReceipts.timestampBuckets) {
    assert.equal(bucketTimestamp5m(entry.unixSeconds * 1000), entry.expectedBucket, entry.name);
    assert.equal(bucketTimestamp5m(new Date(entry.unixSeconds * 1000)), entry.expectedBucket, entry.name);
    assert.equal(bucketTimestamp5m(entry.isoInput), entry.expectedBucket, entry.name);
    assert.equal(isValidTimestampBucket5m(entry.expectedBucket), true, entry.name);
  }
  assert.throws(() => bucketTimestamp5m(Number.NaN), TypeError);
  assert.throws(() => bucketTimestamp5m("not-a-date"), TypeError);

  assert.ok(fixture.trustReceipts.valid.length >= 3);
  for (const entry of fixture.trustReceipts.valid) {
    const decoded = decodeTrustReceiptV1(entry.receipt);
    const result = verifyTrustReceiptV1(decoded);
    assert.equal(result.valid, true, `${entry.name}: ${result.errors.join("; ")}`);
    assert.equal(result.tier, entry.expectedTier, entry.name);
    assert.equal(result.claims?.hardwareAttested, entry.expectedHardwareAttested, entry.name);
    assert.equal(result.verificationLevel, entry.expectedVerificationLevel, entry.name);
    const json = JSON.stringify(decoded).toLowerCase();
    for (const term of TRUST_RECEIPT_FORBIDDEN_TERMS) {
      assert.equal(json.includes(term), false, `${entry.name} leaked ${term}`);
    }
  }

  assert.ok(fixture.trustReceipts.invalid.length >= 20);
  for (const entry of fixture.trustReceipts.invalid) {
    assert.throws(() => decodeTrustReceiptV1(entry.receipt), `${entry.name} (${entry.reason}) should throw`);
    const result = verifyTrustReceiptV1(entry.receipt);
    assert.equal(result.valid, false, `${entry.name} should be invalid`);
    assert.ok(result.errors.length > 0, entry.name);
    for (const err of result.errors) {
      const lower = err.toLowerCase();
      for (const term of TRUST_RECEIPT_FORBIDDEN_TERMS) {
        assert.equal(lower.includes(term), false, `${entry.name} error leaked ${term}: ${err}`);
      }
    }
  }

  // Deterministic expiry check: default omits expiry evaluation; nowSeconds enables it.
  const firstValid = fixture.trustReceipts.valid[0].receipt;
  assert.equal(verifyTrustReceiptV1(firstValid).valid, true);
  assert.equal(verifyTrustReceiptV1(firstValid, { nowSeconds: 1795999999 }).valid, true);
  const expired = verifyTrustReceiptV1(firstValid, { nowSeconds: 1796000000 });
  assert.equal(expired.valid, false);
  assert.deepEqual(expired.claims?.expiredCertifications, ["zdrcanary"]);

  // Explicit undefined for optional fields is rejected by Schema.optionalKey.
  assert.throws(() =>
    decodeTrustReceiptV1({
      ...(firstValid as Record<string, unknown>),
      timestampBucket: undefined,
    }),
  );

  // All R1 forbidden keys are rejected even in nested arrays/objects.
  const allR1 = [
    "prompt", "promptText", "promptHash", "response", "responseText", "responseHash",
    "email", "userId", "user_id", "apiKeyId", "ip", "ipAddress", "mainWallet",
    "ringWallet", "channel", "channelAddress", "nonce", "signature", "cookie", "token",
  ];
  for (const key of allR1) {
    const mutated = structuredClone(firstValid) as Record<string, Record<string, unknown>>;
    mutated.registry[key] = "x";
    assert.equal(verifyTrustReceiptV1(mutated).valid, false, `R1 key ${key} must fail`);
  }
});

test("TrustReceiptV1 raw JSON strictness, prototype-chain checks, and bucketTimestamp5m range guard", () => {
  const fixturePath = new URL("../../../fixtures/protocol-conformance.json", import.meta.url);
  const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as {
    trustReceipts: {
      valid: Array<{ receipt: Record<string, unknown> }>;
    };
  };
  const validObj = fixture.trustReceipts.valid[0].receipt;
  const validJson = JSON.stringify(validObj);

  // Valid raw JSON parses and verifies cleanly (including deterministic expiry).
  const parsed = parseTrustReceiptV1(validJson);
  assert.equal(parsed.schema, "untethered.trust-receipt.v1");
  assert.equal(verifyTrustReceiptV1Json(validJson).valid, true);
  assert.equal(verifyTrustReceiptV1Json(validJson, { nowSeconds: 1796000000 }).valid, false);

  // Duplicate keys (including unicode-escaped keys and nested keys) are rejected neutrally.
  const dupSchema = validJson.replace(
    '"schema":"untethered.trust-receipt.v1"',
    '"schema":"solana","schema":"untethered.trust-receipt.v1"',
  );
  const dupUnicodeSchema = validJson.replace(
    '"schema":"untethered.trust-receipt.v1"',
    '"\\u0073chema":"solana","schema":"untethered.trust-receipt.v1"',
  );
  const dupNested = validJson.replace(
    '"promptStored":false',
    '"promptStored":true,"promptStored":false',
  );
  for (const raw of [dupSchema, dupUnicodeSchema, dupNested]) {
    assert.throws(() => parseTrustReceiptV1(raw), TypeError);
    const res = verifyTrustReceiptV1Json(raw);
    assert.equal(res.valid, false);
    assert.ok(res.errors.length > 0);
    for (const err of res.errors) {
      for (const term of TRUST_RECEIPT_FORBIDDEN_TERMS) {
        assert.equal(err.toLowerCase().includes(term), false, err);
      }
    }
  }

  // Non-integer JSON number tokens (.0, -0, exponent, fraction, negative) are rejected.
  const nonIntMutations = [
    validJson.replace('"expiresAt":1796000000', '"expiresAt":1796000000.0'),
    validJson.replace('"expiresAt":1796000000', '"expiresAt":1e2'),
    validJson.replace('"expiresAt":1796000000', '"expiresAt":0.5'),
    validJson.replace('"expiresAt":1796000000', '"expiresAt":-1'),
    validJson.replace('"cacheRetainedTokens":0', '"cacheRetainedTokens":0.0'),
    validJson.replace('"cacheRetainedTokens":0', '"cacheRetainedTokens":-0'),
  ];
  for (const raw of nonIntMutations) {
    assert.notEqual(raw, validJson);
    assert.throws(() => parseTrustReceiptV1(raw), TypeError);
    assert.equal(verifyTrustReceiptV1Json(raw).valid, false);
  }

  // Malformed JSON rejects without leaking R2 terms from raw input.
  for (const malformed of ["", "{solana", "{\"schema\":\"solana\",", "123solana", "{\"a\":1,}"]) {
    assert.throws(() => parseTrustReceiptV1(malformed), TypeError);
    const res = verifyTrustReceiptV1Json(malformed);
    assert.equal(res.valid, false);
    for (const err of res.errors) {
      for (const term of TRUST_RECEIPT_FORBIDDEN_TERMS) {
        assert.equal(err.toLowerCase().includes(term), false, err);
      }
    }
  }

  // Prototype-polluted top-level and nested objects/arrays are rejected.
  const topProto = structuredClone(validObj);
  Object.setPrototypeOf(topProto, { prompt: "x" });
  assert.throws(() => decodeTrustReceiptV1(topProto), TypeError);
  assert.equal(verifyTrustReceiptV1(topProto).valid, false);

  const nestedProto = structuredClone(validObj);
  Object.setPrototypeOf(nestedProto.privacy as object, { solana: "leak" });
  assert.throws(() => decodeTrustReceiptV1(nestedProto), TypeError);
  assert.equal(verifyTrustReceiptV1(nestedProto).valid, false);

  const arrayProto = structuredClone(validObj);
  Object.setPrototypeOf((arrayProto.registry as { certifications: unknown[] }).certifications, { prompt: "x" });
  assert.throws(() => decodeTrustReceiptV1(arrayProto), TypeError);
  assert.equal(verifyTrustReceiptV1(arrayProto).valid, false);

  const itemProto = structuredClone(validObj);
  Object.setPrototypeOf((itemProto.registry as { certifications: object[] }).certifications[0], { token: "x" });
  assert.throws(() => decodeTrustReceiptV1(itemProto), TypeError);
  assert.equal(verifyTrustReceiptV1(itemProto).valid, false);

  // bucketTimestamp5m throws explicit year-range RangeError on out-of-range finite ms (e.g. 1e20).
  assert.throws(
    () => bucketTimestamp5m(1e20),
    (err: unknown) =>
      err instanceof RangeError && err.message === "Timestamp year out of supported ISO-8601 range",
  );
  assert.throws(
    () => bucketTimestamp5m(-1e20),
    (err: unknown) =>
      err instanceof RangeError && err.message === "Timestamp year out of supported ISO-8601 range",
  );
});

test("Proximus TEE manifest, admission hash, trust receipt, and proximus-tee-v1 receipt verification", () => {
  const privacy = {
    tier: "attested-e2ee" as const,
    backend: "proximus" as const,
    cpu: "sev-snp" as const,
    measurement: "ab".repeat(48),
    imageDigest: `sha256:${"11".repeat(32)}`,
    manifestSha256: "22".repeat(32),
    tlsSpkiSha256: "33".repeat(32),
    verifierEd25519: "44".repeat(32),
  };
  const manifest = decodeManifest({ ...route, privacy });
  const adm1 = proximusAdmissionHash(manifest);
  const manifest2 = decodeManifest({
    ...route,
    privacy: { ...privacy, measurement: "cd".repeat(48) },
  });
  assert.notDeepEqual(hashManifest(manifest), hashManifest(manifest2));
  assert.notDeepEqual(adm1, proximusAdmissionHash(manifest2));

  // TrustReceiptV1 attested-e2ee:proximus validates cleanly
  const verifiedReceipt = verifyTrustReceiptV1({
    schema: "untethered.trust-receipt.v1",
    timestampBucket: "2026-12-18T00:00:00Z",
    privacy: {
      tier: "attested-e2ee:proximus",
      cpu: "sev-snp",
      measurement: privacy.measurement,
      imageDigest: privacy.imageDigest,
      manifestSha256: privacy.manifestSha256,
      verifierEd25519: privacy.verifierEd25519,
      quoteSha256: "55".repeat(32),
      gpuEvidenceSha256: "66".repeat(32),
      tlsPeerKeySha256: privacy.tlsSpkiSha256,
    },
    registry: {
      network: "devnet",
      program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP",
      provider: "DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM",
      manifestHash: hashManifest(manifest).toString("hex"),
      evidenceHash: adm1.toString("hex"),
      certifications: [],
    },
    retention: { promptStored: false, responseStored: false, cacheRetainedTokens: 0 },
    payment: { mode: "hosted-credit", costUnits: "200", contentSentToBilling: false },
  });
  assert.equal(verifiedReceipt.valid, true, verifiedReceipt.errors.join("; "));
  assert.equal(verifiedReceipt.tier, "attested-e2ee:proximus");
  assert.equal(verifiedReceipt.attestationBackend, "proximus");
  assert.equal(verifiedReceipt.claims?.hardwareAttested, true);

  // Full proximus-tee-v1 receipt verification (SEV-SNP + TDX v5 + tampering checks)
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const verifierHex = spki.subarray(spki.length - 32).toString("hex");
  const nonce = "aa".repeat(32);
  const serverNonce = "bb".repeat(32);
  const nowMs = Date.parse("2026-12-18T00:00:00.000Z");
  const verifiedAt = nowMs - 1000;
  const expiresAt = "2026-12-18T00:05:00.000Z";
  const validUntil = "2026-12-18T00:00:59.000Z";

  for (const cpu of ["sev-snp", "tdx"] as const) {
    const policy = {
      workspace_id: "25ef0ec9-2d85-483d-8a07-76a8e0fdff6c",
      assignment_id: "23ec13d9-5bd2-4bba-a359-a45178cccbf9",
      hostname: "gpu-01.proximus.sh",
      image_digest: privacy.imageDigest,
      manifest_sha256: privacy.manifestSha256,
      cpu,
      measurement: privacy.measurement,
      tls_spki_sha256: privacy.tlsSpkiSha256,
      verifier_ed25519: verifierHex,
    };
    const report = createHash("sha512")
      .update(
        JSON.stringify([
          PROXIMUS_TEE_VERSION_V1,
          policy.workspace_id,
          policy.assignment_id,
          nonce,
          serverNonce,
          policy.hostname,
          policy.tls_spki_sha256,
          policy.image_digest,
          policy.manifest_sha256,
          policy.cpu,
          policy.measurement,
          policy.verifier_ed25519,
          expiresAt,
        ]),
      )
      .digest("hex");
    const gpuNonce = createHash("sha256").update(Buffer.from(report, "hex")).digest("hex");
    const cpuRaw = cpu === "sev-snp" ? Buffer.alloc(256, 0) : Buffer.alloc(54 + 600, 0);
    if (cpu === "sev-snp") {
      Buffer.from(report, "hex").copy(cpuRaw, 80);
      Buffer.from(policy.measurement, "hex").copy(cpuRaw, 144);
    } else {
      cpuRaw.writeUInt16LE(5, 0);
      Buffer.from(policy.measurement, "hex").copy(cpuRaw, 54 + 136);
      Buffer.from(report, "hex").copy(cpuRaw, 54 + 520);
    }
    const gpuRaw = Buffer.from("synthetic-gpu-cc-evidence", "utf8");
    const cpuSha = createHash("sha256").update(cpuRaw).digest("hex");
    const gpuSha = createHash("sha256").update(gpuRaw).digest("hex");
    const verdict = Buffer.from(
      JSON.stringify([
        PROXIMUS_TEE_VERSION_V1,
        report,
        gpuNonce,
        verifiedAt,
        cpuSha,
        gpuSha,
        true,
        false,
        true,
        false,
      ]),
    );
    const sig = sign(null, verdict, privateKey).toString("base64");
    const envelope = {
      ok: true,
      data: {
        challenge: {
          version: PROXIMUS_TEE_VERSION_V1,
          workspace_id: policy.workspace_id,
          assignment_id: policy.assignment_id,
          nonce,
          server_nonce: serverNonce,
          hostname: policy.hostname,
          tls_spki_sha256: policy.tls_spki_sha256,
          image_digest: policy.image_digest,
          manifest_sha256: policy.manifest_sha256,
          cpu: policy.cpu,
          measurement: policy.measurement,
          verifier_ed25519: verifierHex,
          expires_at: expiresAt,
          report_data: report,
          gpu_nonce: gpuNonce,
        },
        evidence: {
          verified_at: verifiedAt,
          cpu_quote: cpuRaw.toString("base64"),
          gpu_evidence: gpuRaw.toString("base64"),
          gpu_cc: true,
          debug: false,
          tls_in_guest: true,
          operator_access: false,
          signature: sig,
        },
        valid_until: validUntil,
      },
    };
    const ok = verifyProximusTeeReceipt(envelope, policy, nonce, nowMs);
    assert.equal(ok.cpu, cpu);
    assert.equal(ok.cpuQuoteSha256, cpuSha);
    assert.throws(() => verifyProximusTeeReceipt(envelope, policy, "ff".repeat(32), nowMs));
    assert.throws(() => verifyProximusTeeReceipt(envelope, policy, nonce, nowMs + 65_000));
    assert.throws(() => verifyProximusTeeReceipt(envelope, policy, nonce, Number.NaN));
    // Spoofed ok:false envelope alongside top-level receipt fields must be rejected.
    assert.throws(() =>
      verifyProximusTeeReceipt({ ok: false, ...envelope.data }, policy, nonce, nowMs),
    );
  }
});
