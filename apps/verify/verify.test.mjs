import test from "node:test";
import assert from "node:assert/strict";
import { matchArtifactDigest, sha256Hex, verifyTrustReceiptV1 } from "./verify.mjs";

const VALID_RECEIPT = {
  schema: "untethered.trust-receipt.v1",
  timestampBucket: "2026-12-03T15:00:00Z",
  privacy: {
    tier: "zde",
    policyHash: "a".repeat(64),
  },
  registry: {
    network: "public-registry",
    program: "6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP",
    provider: "11111111111111111111111111111111",
    manifestHash: "b".repeat(64),
    evidenceHash: "c".repeat(64),
    certifications: [
      { label: "zdr-canary", expiresAt: 1796000000, evidenceHash: "d".repeat(64) },
    ],
  },
  retention: {
    promptStored: false,
    responseStored: false,
    cacheRetainedTokens: 0,
    zdrCanaryImageDigest: `sha256:${"e".repeat(64)}`,
  },
  payment: {
    mode: "ephemeral-rings-channel",
    costUnits: "1500",
    contentSentToBilling: false,
  },
};

test("verifyTrustReceiptV1 accepts valid anonymous receipt and matches uploaded evidence hash", async () => {
  const bytes = new TextEncoder().encode("zero-data-retention-policy-v1");
  const digest = await sha256Hex(bytes);
  const receipt = structuredClone(VALID_RECEIPT);
  receipt.privacy.policyHash = digest;

  const res = verifyTrustReceiptV1(JSON.stringify(receipt));
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.deepEqual(matchArtifactDigest(res.receipt, digest), ["privacy.policyHash"]);
  assert.deepEqual(matchArtifactDigest(res.receipt, "0".repeat(64)), []);
});

test("verifyTrustReceiptV1 rejects forbidden prompt/wallet keys, retention violations, and nulls", () => {
  const withPrompt = structuredClone(VALID_RECEIPT);
  withPrompt.prompt = "secret user message";
  const r1 = verifyTrustReceiptV1(withPrompt);
  assert.equal(r1.ok, false);
  assert.ok(r1.errors.some((e) => e.includes('Forbidden identifying or content field "prompt"')));

  const withStored = structuredClone(VALID_RECEIPT);
  withStored.retention.promptStored = true;
  const r2 = verifyTrustReceiptV1(withStored);
  assert.equal(r2.ok, false);

  const withNull = structuredClone(VALID_RECEIPT);
  withNull.extra = null;
  const r3 = verifyTrustReceiptV1(withNull);
  assert.equal(r3.ok, false);
});
