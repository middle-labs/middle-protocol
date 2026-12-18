/**
 * Standalone, zero-dependency, cookie-free TrustReceipt v1 & SHA-256 evidence verifier.
 * Runs identically in modern browsers (Web Crypto) and Node.js 24+ (globalThis.crypto.subtle).
 */

export const EXPECTED_SCHEMA = "untethered.trust-receipt.v1";

const FORBIDDEN_KEYS = new Set([
  "prompt",
  "prompts",
  "response",
  "responses",
  "messages",
  "content",
  "completion",
  "user",
  "userId",
  "user_id",
  "email",
  "account",
  "wallet",
  "buyer",
  "buyerPubkey",
  "buyer_pubkey",
  "apiKey",
  "api_key",
  "sessionId",
  "session_id",
  "ip",
  "ipAddress",
  "ip_address",
  "requestId",
  "request_id",
  "txSignature",
  "tx_signature",
  "channelId",
  "channel_id",
]);

const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_96 = /^[0-9a-f]{96}$/;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const ISO_BUCKET = /^\d{4}-\d{2}-\d{2}T\d{2}:(00|15|30|45):00Z$/;
const DECIMAL_U64 = /^(0|[1-9][0-9]*)$/;

function walkForbiddenKeys(value, path = "$", violations = []) {
  if (value === null) {
    violations.push(`Explicit null is disallowed at ${path}`);
    return violations;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => walkForbiddenKeys(item, `${path}[${idx}]`, violations));
    return violations;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(k)) {
        violations.push(`Forbidden identifying or content field "${k}" at ${path}.${k}`);
      }
      walkForbiddenKeys(v, `${path}.${k}`, violations);
    }
  }
  return violations;
}

/**
 * Computes lowercase hex SHA-256 using Web Crypto (`crypto.subtle`) — works in browser and Node 24+.
 * @param {Uint8Array | ArrayBuffer} bytes
 * @returns {Promise<string>}
 */
export async function sha256Hex(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", view);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Verifies a `TrustReceipt v1` JSON string or object strictly against R1/R2 anonymous-receipt rules.
 * @param {string | Record<string, unknown>} input
 */
export function verifyTrustReceiptV1(input) {
  let receipt = input;
  if (typeof input === "string") {
    try {
      receipt = JSON.parse(input);
    } catch (err) {
      return { ok: false, errors: [`Invalid JSON: ${err.message}`], checks: [] };
    }
  }
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { ok: false, errors: ["Receipt must be a JSON object"], checks: [] };
  }

  const errors = [];
  const checks = [];

  const forbidden = walkForbiddenKeys(receipt);
  if (forbidden.length > 0) {
    errors.push(...forbidden);
  } else {
    checks.push("No forbidden prompt, response, wallet, or user-identifying keys");
  }

  if (receipt.schema !== EXPECTED_SCHEMA) {
    errors.push(`schema must equal "${EXPECTED_SCHEMA}"`);
  } else {
    checks.push(`Schema matches ${EXPECTED_SCHEMA}`);
  }

  if (typeof receipt.timestampBucket !== "string" || !ISO_BUCKET.test(receipt.timestampBucket)) {
    errors.push("timestampBucket must be a UTC 15-minute bucket (YYYY-MM-DDTHH:{00|15|30|45}:00Z)");
  } else {
    checks.push(`15-minute coarse timestamp bucket (${receipt.timestampBucket})`);
  }

  const privacy = receipt.privacy;
  if (!privacy || typeof privacy !== "object") {
    errors.push("Missing privacy object");
  } else if (privacy.tier === "zde") {
    if (typeof privacy.policyHash !== "string" || !HEX_64.test(privacy.policyHash)) {
      errors.push("privacy.policyHash must be 64 lowercase hex characters for ZDE tier");
    } else {
      checks.push("ZDE tier policyHash is valid 256-bit SHA-256 hex");
    }
  } else if (privacy.tier === "attested-e2ee:tinfoil") {
    if (typeof privacy.configRepo !== "string" || !privacy.configRepo.includes("/")) {
      errors.push("privacy.configRepo must be an owner/repo string");
    }
    for (const f of ["releaseDigest", "quoteSha256", "tlsPeerKeySha256"]) {
      if (typeof privacy[f] !== "string" || !HEX_64.test(privacy[f])) {
        errors.push(`privacy.${f} must be 64 lowercase hex characters`);
      }
    }
    if (errors.length === 0) checks.push("Attested E2EE (Tinfoil) release, quote, and TLS SPKI hashes valid");
  } else if (privacy.tier === "attested-e2ee:proximus") {
    if (privacy.cpu !== "sev-snp" && privacy.cpu !== "tdx") {
      errors.push("privacy.cpu must be sev-snp or tdx for Proximus TEE tier");
    }
    if (typeof privacy.measurement !== "string" || !HEX_96.test(privacy.measurement) || /^0+$/.test(privacy.measurement)) {
      errors.push("privacy.measurement must be 96 non-zero lowercase hex characters");
    }
    if (
      typeof privacy.imageDigest !== "string" ||
      !/^sha256:[a-f0-9]{64}$/.test(privacy.imageDigest) ||
      /^0+$/.test(privacy.imageDigest.slice(7))
    ) {
      errors.push("privacy.imageDigest must be sha256:<64-non-zero-hex>");
    }
    for (const f of ["manifestSha256", "verifierEd25519", "quoteSha256", "gpuEvidenceSha256", "tlsPeerKeySha256"]) {
      if (typeof privacy[f] !== "string" || !HEX_64.test(privacy[f]) || /^0+$/.test(privacy[f])) {
        errors.push(`privacy.${f} must be 64 non-zero lowercase hex characters`);
      }
    }
    if (errors.length === 0) checks.push("Attested E2EE (Proximus TEE) measurement, verifier, quote, GPU evidence, and TLS SPKI hashes valid");
  } else if (privacy.tier === "attested-e2ee:nitro") {
    for (const f of ["pcr0", "pcr3"]) {
      if (typeof privacy[f] !== "string" || !HEX_96.test(privacy[f])) {
        errors.push(`privacy.${f} must be 96 lowercase hex characters (SHA-384)`);
      }
    }
    for (const f of ["quoteSha256", "tlsPeerKeySha256"]) {
      if (typeof privacy[f] !== "string" || !HEX_64.test(privacy[f])) {
        errors.push(`privacy.${f} must be 64 lowercase hex characters`);
      }
    }
    if (errors.length === 0) checks.push("Attested E2EE (AWS Nitro) PCR0/PCR3, quote, and TLS SPKI hashes valid");
  } else {
    errors.push(`Unsupported privacy.tier "${String(privacy.tier)}"`);
  }

  const reg = receipt.registry;
  if (!reg || typeof reg !== "object") {
    errors.push("Missing registry object");
  } else {
    for (const f of ["manifestHash", "evidenceHash"]) {
      if (typeof reg[f] !== "string" || !HEX_64.test(reg[f])) {
        errors.push(`registry.${f} must be 64 lowercase hex characters`);
      }
    }
    if (!Array.isArray(reg.certifications)) {
      errors.push("registry.certifications must be an array");
    } else {
      for (const cert of reg.certifications) {
        if (!cert || typeof cert.label !== "string" || !HEX_64.test(cert.evidenceHash ?? "")) {
          errors.push("Each registry certification must include label and 64-hex evidenceHash");
        }
      }
      checks.push(`Registry manifest, evidence, and ${reg.certifications.length} certification(s) well-formed`);
    }
  }

  const ret = receipt.retention;
  if (!ret || typeof ret !== "object") {
    errors.push("Missing retention object");
  } else {
    if (ret.promptStored !== false || ret.responseStored !== false) {
      errors.push("retention.promptStored and retention.responseStored must both be false");
    } else {
      checks.push("Zero retention verified (promptStored=false, responseStored=false)");
    }
    if (!Number.isInteger(ret.cacheRetainedTokens) || ret.cacheRetainedTokens < 0) {
      errors.push("retention.cacheRetainedTokens must be a non-negative integer");
    }
    if (ret.zdrCanaryImageDigest !== undefined && !SHA256_DIGEST.test(ret.zdrCanaryImageDigest)) {
      errors.push("retention.zdrCanaryImageDigest must match sha256:<64-hex>");
    }
  }

  const pay = receipt.payment;
  if (!pay || typeof pay !== "object") {
    errors.push("Missing payment object");
  } else {
    if (pay.contentSentToBilling !== false) {
      errors.push("payment.contentSentToBilling must be false");
    } else {
      checks.push("Billing isolation verified (contentSentToBilling=false)");
    }
    if (typeof pay.costUnits !== "string" || !DECIMAL_U64.test(pay.costUnits)) {
      errors.push("payment.costUnits must be an unsigned decimal string");
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    checks,
    receipt: errors.length === 0 ? receipt : null,
  };
}

/**
 * Matches a locally computed SHA-256 hex digest against all hash commitments in a verified receipt.
 */
export function matchArtifactDigest(receipt, sha256HexDigest) {
  const digest = sha256HexDigest.toLowerCase();
  const matches = [];
  if (!HEX_64.test(digest) || /^0+$/.test(digest)) {
    return matches;
  }
  if (receipt?.privacy?.policyHash === digest) matches.push("privacy.policyHash");
  if (receipt?.privacy?.quoteSha256 === digest) matches.push("privacy.quoteSha256");
  if (receipt?.privacy?.gpuEvidenceSha256 === digest) matches.push("privacy.gpuEvidenceSha256");
  if (receipt?.privacy?.manifestSha256 === digest) matches.push("privacy.manifestSha256");
  if (receipt?.privacy?.imageDigest === `sha256:${digest}`) matches.push("privacy.imageDigest");
  if (receipt?.privacy?.releaseDigest === digest) matches.push("privacy.releaseDigest");
  if (receipt?.registry?.manifestHash === digest) matches.push("registry.manifestHash");
  if (receipt?.registry?.evidenceHash === digest) matches.push("registry.evidenceHash");
  for (const cert of receipt?.registry?.certifications ?? []) {
    if (cert.evidenceHash === digest) {
      matches.push(`registry.certifications[${cert.label}].evidenceHash`);
    }
  }
  return matches;
}
