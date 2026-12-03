import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { connectTinfoil, TINFOIL_DEPLOYMENT_PATH } from "./tinfoil.js";

const origin = "https://router.example";
const config = {
  endpoint: origin, configRepo: "owner/router",
  releaseDigest: "11".repeat(32), manifestHash: "22".repeat(32),
  network: "fixture-network", program: "fixture-program",
};
const proof = {
  securityVerified: true, configRepo: config.configRepo, enclaveHost: "router.example",
  releaseDigest: `sha256:${config.releaseDigest}`, tlsPublicKey: "33".repeat(32), enclaveFingerprint: "fixture",
};
const scope = { network: config.network, program: config.program, manifestHash: config.manifestHash };

test("Tinfoil rejects an untrusted release or endpoint before making an application request", async () => {
  for (const change of [
    { securityVerified: false }, { releaseDigest: "44".repeat(32) },
    { enclaveHost: "substitute.example" }, { configRepo: "substitute/router" },
    { tlsPublicKey: "" },
  ]) {
    const connect = connectTinfoil(config, async () => ({ ...proof, ...change }), async () => {
      assert.fail("No application connection should be attempted");
    });
    await assert.rejects(connect(new AbortController().signal), /approved release/);
  }
});

test("Tinfoil checks the public deployment descriptor on the attested TLS key", async () => {
  const verify = async () => proof;
  const connect = connectTinfoil(config, verify, async (request, publicKey) => {
    assert.equal(request.url, origin + TINFOIL_DEPLOYMENT_PATH);
    assert.equal(request.body, null);
    assert.equal(publicKey, proof.tlsPublicKey);
    return Response.json(scope);
  });
  const result = await connect(new AbortController().signal);
  assert.equal(result.publicKey, proof.tlsPublicKey);
  assert.match(result.evidenceHash, /^[0-9a-f]{64}$/);

  for (const mismatch of [{ network: "other" }, { program: "other" }, { manifestHash: "00".repeat(32) }]) {
    const wrongScope = connectTinfoil(config, verify, async () => Response.json({ ...scope, ...mismatch }));
    await assert.rejects(wrongScope(new AbortController().signal), /marketplace/);
  }
});

test("Tinfoil surfaces quoteSha256, tlsPeerKeySha256, releaseDigest, configRepo, and quoteBase64 from bundle report", async () => {
  const report = {
    format: "https://tinfoil.sh/predicate/sev-snp-v1",
    body: Buffer.from("synthetic-sev-snp-report").toString("base64"),
  };
  const expectedQuoteSha256 = createHash("sha256")
    .update(report.format + report.body)
    .digest("hex");
  const expectedQuoteBase64 = Buffer.from(JSON.stringify(report), "utf8").toString("base64");

  const connect = connectTinfoil(
    config,
    async () => ({ ...proof, attestationReport: report }),
    async () => Response.json(scope),
  );
  const result = await connect(new AbortController().signal);
  assert.equal(result.quoteSha256, expectedQuoteSha256);
  assert.equal(result.tlsPeerKeySha256, proof.tlsPublicKey);
  assert.equal(result.releaseDigest, config.releaseDigest);
  assert.equal(result.configRepo, config.configRepo);
  assert.equal(result.quoteBase64, expectedQuoteBase64);

  const badQuoteConnect = connectTinfoil(
    config,
    async () => ({ ...proof, quoteSha256: "00".repeat(32) }),
    async () => Response.json(scope),
  );
  await assert.rejects(badQuoteConnect(new AbortController().signal), /approved release/);

  assert.throws(
    () => connectTinfoil({ ...config, releaseDigest: "00".repeat(32) }),
    /Invalid Tinfoil deployment pin/,
  );

  assert.throws(
    () => connectTinfoil({ ...config, manifestHash: "00".repeat(32) }),
    /Invalid Tinfoil deployment pin/,
  );

  const zeroTlsConnect = connectTinfoil(
    config,
    async () => ({ ...proof, tlsPublicKey: "00".repeat(32) }),
    async () => assert.fail("No application connection should be attempted"),
  );
  await assert.rejects(zeroTlsConnect(new AbortController().signal), /approved release/);
});
