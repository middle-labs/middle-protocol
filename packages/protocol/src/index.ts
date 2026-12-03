import { createHash } from "node:crypto";
import { address } from "@solana/kit";
import { Schema } from "effect";

const MAX_U64 = (1n << 64n) - 1n;
const TOKENS_PER_MILLION = 1_000_000n;
const TOKEN_BUCKETS = ["input", "output", "cacheRead", "cacheWrite"] as const;

export const TokenPricesSchema = Schema.Struct({
  input: Schema.String,
  output: Schema.String,
  cacheRead: Schema.String,
  cacheWrite: Schema.String,
});

export const RouteManifestSchema = Schema.Struct({
  version: Schema.Literal(3),
  provider: Schema.String,
  endpoint: Schema.String,
  model: Schema.String,
  prices: TokenPricesSchema,
  /** USDC base units per request, paid by voucher before the model runs. */
  minimumCharge: Schema.String,
  privacy: Schema.Union([
    Schema.Struct({
      tier: Schema.Literal("attested-e2ee"),
      pcr0: Schema.String,
      pcr3: Schema.String,
    }),
    Schema.Struct({
      tier: Schema.Literal("attested-e2ee"),
      backend: Schema.Literal("tinfoil"),
      configRepo: Schema.String,
      releaseDigest: Schema.String,
    }),
    Schema.Struct({
      tier: Schema.Literal("zde"),
      policyHash: Schema.String,
    }),
  ]),
});

export type RouteManifest = typeof RouteManifestSchema.Type;
export type TokenPrices = typeof TokenPricesSchema.Type;

/** The input bucket excludes cache hits and writes. */
export type TokenUsage = Readonly<Record<(typeof TOKEN_BUCKETS)[number], number>>;

const decode = Schema.decodeUnknownSync(RouteManifestSchema);

function parseUnits(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value)) {
    throw new TypeError("Expected a decimal USDC base-unit amount");
  }

  const units = BigInt(value);
  if (units > MAX_U64) throw new RangeError("USDC amount exceeds u64");
  return units;
}

function requireDigest(value: string, length: number): void {
  if (value.length !== length || !/^[a-f0-9]+$/.test(value) || /^0+$/.test(value)) {
    throw new TypeError("Invalid deployment measurement or policy digest");
  }
}

export function decodeManifest(input: unknown): RouteManifest {
  if (input !== null && typeof input === "object" && (input as { version?: unknown }).version === 2) {
    throw new TypeError("Manifest version 2 is retired: add minimumCharge and set version 3");
  }
  let manifest: RouteManifest;
  try {
    manifest = decode(input, { onExcessProperty: "error" });
  } catch {
    throw new TypeError("Invalid route manifest schema");
  }

  address(manifest.provider);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(manifest.model)) {
    throw new TypeError("Invalid route model identifier");
  }

  let endpoint: URL;
  try {
    endpoint = new URL(manifest.endpoint);
  } catch {
    throw new TypeError("Expected a provider HTTPS origin");
  }
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
    endpoint.pathname !== "/" || endpoint.search || endpoint.hash) {
    throw new TypeError("Expected a provider HTTPS origin");
  }

  TOKEN_BUCKETS.forEach((bucket) => parseUnits(manifest.prices[bucket]));
  if (parseUnits(manifest.minimumCharge) === 0n) throw new TypeError("minimumCharge must be at least 1");
  if (manifest.privacy.tier === "attested-e2ee") {
    if ("backend" in manifest.privacy) {
      if (!/^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}\/[a-zA-Z0-9_.-]{1,100}$/.test(manifest.privacy.configRepo) ||
          [".", ".."].includes(manifest.privacy.configRepo.split("/")[1])) {
        throw new TypeError("Invalid Tinfoil configuration repository");
      }
      requireDigest(manifest.privacy.releaseDigest, 64);
    } else {
      requireDigest(manifest.privacy.pcr0, 96);
      requireDigest(manifest.privacy.pcr3, 96);
    }
  } else {
    requireDigest(manifest.privacy.policyHash, 64);
  }

  return { ...manifest, endpoint: endpoint.origin };
}

/** The existing Anchor channel pins this digest; admission proves the same digest. */
export function hashManifest(manifest: RouteManifest): Buffer {
  const normalized = decodeManifest(manifest);
  const { provider, endpoint, model, prices, minimumCharge, privacy } = normalized;
  const privacyFields = privacy.tier === "attested-e2ee"
    ? "backend" in privacy
      ? [privacy.tier, privacy.backend, privacy.configRepo, privacy.releaseDigest]
      : [privacy.tier, privacy.pcr0, privacy.pcr3]
    : [privacy.tier, privacy.policyHash];
  const canonical = [
    "untethered-provider-v3",
    provider,
    endpoint,
    model,
    TOKEN_BUCKETS.map((bucket) => prices[bucket]),
    minimumCharge,
    privacyFields,
  ];
  return createHash("sha256").update(JSON.stringify(canonical)).digest();
}

export function zdeAdmissionHash(manifest: RouteManifest): Buffer {
  if (manifest.privacy.tier !== "zde") throw new TypeError("Expected a ZDE route");
  return createHash("sha256")
    .update("untethered-zde-admission-v2\0")
    .update(hashManifest(manifest))
    .update(Buffer.from(manifest.privacy.policyHash, "hex"))
    .digest();
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError("Expected a non-negative safe integer token count");
  }
  return value;
}

function validateUsage(usage: TokenUsage): TokenUsage {
  count(count(usage.input) + count(usage.output) + count(usage.cacheRead) + count(usage.cacheWrite));
  return usage;
}

/** Sum weighted buckets before rounding the final charge up to a USDC base unit. */
export function priceUsage(prices: TokenPrices, usage: TokenUsage): bigint {
  validateUsage(usage);
  const numerator = TOKEN_BUCKETS.reduce(
    (sum, bucket) => sum + BigInt(usage[bucket]) * parseUnits(prices[bucket]),
    0n,
  );
  const charge = (numerator + TOKENS_PER_MILLION - 1n) / TOKENS_PER_MILLION;
  if (charge > MAX_U64) throw new RangeError("USDC charge exceeds u64");
  return charge;
}

/** What a request costs: the metered price, or the minimum charge when that is larger. At least 1. */
export function chargeFor(terms: Pick<RouteManifest, "prices" | "minimumCharge">, usage: TokenUsage): bigint {
  const metered = priceUsage(terms.prices, usage);
  const minimum = parseUnits(terms.minimumCharge);
  return metered > minimum ? metered : minimum;
}

export const ROUTER_PATHS = { start: "/v1/router/start", release: "/v1/router/release" } as const;

/** The provider's journal position for the channel, in USDC base units, as of the reply. */
export const CUMULATIVE_HEADER = "x-router-cumulative";

/** Sent after the minimum charge is journaled, when the metered price is above it. */
export interface Quote {
  readonly usage: TokenUsage;
  /** Total charge for the request, including the minimum charge already paid. */
  readonly charge: bigint;
}

export function encodeQuote(quote: Quote): { usage: TokenUsage; charge: string } {
  const usage = Object.fromEntries(TOKEN_BUCKETS.map((bucket) => [bucket, quote.usage[bucket]])) as TokenUsage;
  return { usage, charge: String(quote.charge) };
}

function exactKeys(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== keys.length || !keys.every((key) => Object.hasOwn(value, key))) {
    throw new TypeError("Invalid provider quote");
  }
  return value as Record<string, unknown>;
}

export function decodeQuote(body: unknown): Quote {
  const { usage, charge } = exactKeys(body, ["usage", "charge"]);
  const buckets = exactKeys(usage, TOKEN_BUCKETS);
  return {
    usage: validateUsage(Object.fromEntries(TOKEN_BUCKETS.map((bucket) => [bucket, buckets[bucket]])) as TokenUsage),
    charge: parseUnits(charge),
  };
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Invalid usage object");
  }
  return value as Record<string, unknown>;
}

function optionalCount(value: unknown): number {
  return value === undefined ? 0 : count(value);
}

export function normalizeOpenAiUsage(value: unknown): TokenUsage {
  const usage = record(value);
  const responses = "input_tokens" in usage;
  const rawDetails = responses ? usage.input_tokens_details : usage.prompt_tokens_details;
  const details = rawDetails === undefined ? {} : record(rawDetails);
  const cacheRead = optionalCount(details.cached_tokens);
  const cacheWrite = optionalCount(details.cache_write_tokens);
  const totalInput = count(responses ? usage.input_tokens : usage.prompt_tokens);
  return validateUsage({
    input: totalInput - cacheRead - cacheWrite,
    output: count(responses ? usage.output_tokens : usage.completion_tokens),
    cacheRead,
    cacheWrite,
  });
}

export function normalizeAnthropicUsage(value: unknown): TokenUsage {
  const usage = record(value);
  return validateUsage({
    input: count(usage.input_tokens),
    output: count(usage.output_tokens),
    cacheRead: optionalCount(usage.cache_read_input_tokens),
    cacheWrite: optionalCount(usage.cache_creation_input_tokens),
  });
}

export const TRUST_RECEIPT_V1_SCHEMA = "untethered.trust-receipt.v1" as const;
export const TRUST_RECEIPT_HEADER = "x-untethered-trust-receipt" as const;
export const TRUST_RECEIPT_TEE_QUOTE_HEADER = "x-untethered-tee-quote" as const;

export const TRUST_RECEIPT_PAYMENT_MODES = [
  "ephemeral-rings-channel",
  "direct-channel",
  "hosted-credit",
] as const;
export type TrustReceiptPaymentMode = (typeof TRUST_RECEIPT_PAYMENT_MODES)[number];

export const TRUST_RECEIPT_FORBIDDEN_KEYS = [
  "prompt",
  "promptText",
  "promptHash",
  "response",
  "responseText",
  "responseHash",
  "email",
  "userId",
  "apiKeyId",
  "ip",
  "ipAddress",
  "mainWallet",
  "ringWallet",
  "channel",
  "channelAddress",
  "nonce",
  "signature",
  "cookie",
  "token",
] as const;

export const TRUST_RECEIPT_FORBIDDEN_TERMS = [
  "solana",
  "on-chain",
  "on chain",
] as const;

const NORMALIZED_R1_FORBIDDEN_KEYS = new Set(
  TRUST_RECEIPT_FORBIDDEN_KEYS.map((key) => key.replace(/[_-]/g, "").toLowerCase()),
);

const MAX_TRUST_CERTIFICATIONS = 64;

export const TrustReceiptPrivacySchema = Schema.Union([
  Schema.Struct({
    tier: Schema.Literal("zde"),
    policyHash: Schema.String,
    tlsPeerKeySha256: Schema.optionalKey(Schema.String),
  }),
  Schema.Struct({
    tier: Schema.Literal("attested-e2ee:nitro"),
    pcr0: Schema.String,
    pcr3: Schema.String,
    quoteSha256: Schema.String,
    tlsPeerKeySha256: Schema.String,
  }),
  Schema.Struct({
    tier: Schema.Literal("attested-e2ee:tinfoil"),
    configRepo: Schema.String,
    releaseDigest: Schema.String,
    quoteSha256: Schema.String,
    tlsPeerKeySha256: Schema.String,
  }),
]);

export const TrustReceiptCertificationSchema = Schema.Struct({
  label: Schema.String,
  expiresAt: Schema.Number,
  evidenceHash: Schema.String,
});

export const TrustReceiptRegistrySchema = Schema.Struct({
  network: Schema.String,
  program: Schema.String,
  provider: Schema.String,
  manifestHash: Schema.String,
  evidenceHash: Schema.String,
  certifications: Schema.Array(TrustReceiptCertificationSchema),
});

export const TrustReceiptRetentionSchema = Schema.Struct({
  promptStored: Schema.Literal(false),
  responseStored: Schema.Literal(false),
  cacheRetainedTokens: Schema.Literal(0),
  zdrCanaryImageDigest: Schema.optionalKey(Schema.String),
});

export const TrustReceiptPaymentSchema = Schema.Struct({
  mode: Schema.Literals(TRUST_RECEIPT_PAYMENT_MODES),
  costUnits: Schema.String,
  contentSentToBilling: Schema.Literal(false),
});

export const TrustReceiptV1Schema = Schema.Struct({
  schema: Schema.Literal(TRUST_RECEIPT_V1_SCHEMA),
  timestampBucket: Schema.optionalKey(Schema.String),
  privacy: TrustReceiptPrivacySchema,
  registry: TrustReceiptRegistrySchema,
  retention: TrustReceiptRetentionSchema,
  payment: TrustReceiptPaymentSchema,
});

export type TrustReceiptPrivacy = typeof TrustReceiptPrivacySchema.Type;
export type TrustReceiptCertification = typeof TrustReceiptCertificationSchema.Type;
export type TrustReceiptRegistry = typeof TrustReceiptRegistrySchema.Type;
export type TrustReceiptRetention = typeof TrustReceiptRetentionSchema.Type;
export type TrustReceiptPayment = typeof TrustReceiptPaymentSchema.Type;
export type TrustReceiptV1 = typeof TrustReceiptV1Schema.Type;

export type TrustReceiptVerificationLevel =
  | "hardware-attested-tee"
  | "policy-claim-only";

export interface TrustReceiptVerificationCheck {
  readonly id: string;
  readonly passed: boolean;
  readonly detail: string;
}

export interface TrustReceiptVerificationResult {
  readonly valid: boolean;
  readonly schema?: typeof TRUST_RECEIPT_V1_SCHEMA;
  readonly verificationLevel?: TrustReceiptVerificationLevel;
  readonly tier?: TrustReceiptPrivacy["tier"];
  readonly attestationBackend?: "nitro" | "tinfoil" | null;
  readonly receipt?: TrustReceiptV1;
  readonly claims?: {
    readonly hardwareAttested: boolean;
    readonly zeroRetentionDeclared: boolean;
    readonly billingContentExcluded: boolean;
    readonly certificationCount: number;
    readonly expiredCertifications: readonly string[];
    readonly paymentMode: TrustReceiptPaymentMode;
  };
  readonly checks: readonly TrustReceiptVerificationCheck[];
  readonly errors: readonly string[];
}

const decodeTrustReceiptRaw = Schema.decodeUnknownSync(TrustReceiptV1Schema);

/**
 * Floors a timestamp (`Date`, Unix epoch milliseconds, or ISO-8601 string)
 * to a 5-minute UTC window formatted as `YYYY-MM-DDTHH:MM:00Z`.
 */
export function bucketTimestamp5m(input?: Date | number | string): string {
  let ms: number;
  if (input === undefined) {
    ms = Date.now();
  } else if (input instanceof Date) {
    ms = input.getTime();
  } else if (typeof input === "number") {
    ms = input;
  } else if (typeof input === "string" && input.trim().length > 0) {
    ms = Date.parse(input);
  } else {
    throw new TypeError("Invalid timestamp for 5-minute bucketing");
  }
  if (!Number.isFinite(ms)) {
    throw new TypeError("Invalid timestamp for 5-minute bucketing");
  }
  const bucketMs = Math.floor(ms / 300_000) * 300_000;
  const bucketed = new Date(bucketMs);
  const year = bucketed.getUTCFullYear();
  if (!Number.isFinite(year) || year < 1970 || year > 9999) {
    throw new RangeError("Timestamp year out of supported ISO-8601 range");
  }
  return `${bucketed.toISOString().slice(0, 19)}Z`;
}

export function isValidTimestampBucket5m(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:(?:00|05|10|15|20|25|30|35|40|45|50|55):00Z$/.test(value)) {
    return false;
  }
  const year = Number(value.slice(0, 4));
  if (year < 1970 || year > 9999) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && `${new Date(parsed).toISOString().slice(0, 19)}Z` === value;
}

const MAX_TRUST_RECEIPT_JSON_DEPTH = 32;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertPlainJsonValue(
  value: unknown,
  seen = new WeakSet<object>(),
): void {
  if (value === null) return;
  const t = typeof value;
  if (t === "string" || t === "number" || t === "boolean") return;
  if (t !== "object") {
    throw new TypeError("Trust receipt must contain only plain JSON values");
  }
  if (seen.has(value as object)) {
    throw new TypeError("Trust receipt must not contain cyclic references");
  }
  seen.add(value as object);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw new TypeError("Trust receipt arrays must be plain JSON arrays");
    }
    for (const item of value) {
      assertPlainJsonValue(item, seen);
    }
    return;
  }
  if (!isPlainObject(value)) {
    throw new TypeError("Trust receipt objects must be plain JSON objects");
  }
  for (const child of Object.values(value)) {
    assertPlainJsonValue(child, seen);
  }
}

function scanStrictReceiptJson(raw: string): void {
  if (typeof raw !== "string") {
    throw new TypeError("Trust receipt must be valid JSON");
  }
  const len = raw.length;
  let pos = 0;

  function skipWs(): void {
    while (pos < len) {
      const code = raw.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function scanString(capture: boolean): string {
    if (pos >= len || raw.charCodeAt(pos) !== 0x22) {
      throw new TypeError("Trust receipt must be valid JSON");
    }
    pos += 1;
    let out = "";
    let chunkStart = pos;
    while (pos < len) {
      const code = raw.charCodeAt(pos);
      if (code === 0x22) {
        if (capture) {
          out += raw.slice(chunkStart, pos);
        }
        pos += 1;
        return out;
      }
      if (code < 0x20) {
        throw new TypeError("Trust receipt must be valid JSON");
      }
      if (code === 0x5c) {
        if (capture) {
          out += raw.slice(chunkStart, pos);
        }
        pos += 1;
        if (pos >= len) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        const esc = raw.charCodeAt(pos);
        pos += 1;
        let ch = "";
        if (esc === 0x22) ch = '"';
        else if (esc === 0x5c) ch = "\\";
        else if (esc === 0x2f) ch = "/";
        else if (esc === 0x62) ch = "\b";
        else if (esc === 0x66) ch = "\f";
        else if (esc === 0x6e) ch = "\n";
        else if (esc === 0x72) ch = "\r";
        else if (esc === 0x74) ch = "\t";
        else if (esc === 0x75) {
          if (pos + 4 > len) {
            throw new TypeError("Trust receipt must be valid JSON");
          }
          const hex = raw.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
            throw new TypeError("Trust receipt must be valid JSON");
          }
          ch = String.fromCharCode(Number.parseInt(hex, 16));
          pos += 4;
        } else {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        if (capture) {
          out += ch;
        }
        chunkStart = pos;
      } else {
        pos += 1;
      }
    }
    throw new TypeError("Trust receipt must be valid JSON");
  }

  function scanNumber(): void {
    let hasNonIntToken = false;
    if (pos < len && raw.charCodeAt(pos) === 0x2d) {
      hasNonIntToken = true;
      pos += 1;
    }
    if (pos >= len) {
      throw new TypeError("Trust receipt must be valid JSON");
    }
    const first = raw.charCodeAt(pos);
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = raw.charCodeAt(pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
      }
    } else if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const c = raw.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    } else {
      throw new TypeError("Trust receipt must be valid JSON");
    }

    if (pos < len && raw.charCodeAt(pos) === 0x2e) {
      hasNonIntToken = true;
      pos += 1;
      if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
        throw new TypeError("Trust receipt must be valid JSON");
      }
      while (pos < len) {
        const c = raw.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    }

    if (pos < len) {
      const exp = raw.charCodeAt(pos);
      if (exp === 0x65 || exp === 0x45) {
        hasNonIntToken = true;
        pos += 1;
        if (pos < len && (raw.charCodeAt(pos) === 0x2b || raw.charCodeAt(pos) === 0x2d)) {
          pos += 1;
        }
        if (pos >= len || raw.charCodeAt(pos) < 0x30 || raw.charCodeAt(pos) > 0x39) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        while (pos < len) {
          const c = raw.charCodeAt(pos);
          if (c >= 0x30 && c <= 0x39) {
            pos += 1;
          } else {
            break;
          }
        }
      }
    }

    if (hasNonIntToken) {
      throw new TypeError("Trust receipt JSON numbers must be non-negative integers");
    }
  }

  function scanValue(depth: number): void {
    if (depth > MAX_TRUST_RECEIPT_JSON_DEPTH) {
      throw new TypeError("Trust receipt JSON exceeds maximum nesting depth");
    }
    skipWs();
    if (pos >= len) {
      throw new TypeError("Trust receipt must be valid JSON");
    }
    const ch = raw.charCodeAt(pos);
    if (ch === 0x7b) {
      pos += 1;
      skipWs();
      const keys = new Set<string>();
      if (pos < len && raw.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return;
      }
      while (true) {
        skipWs();
        const key = scanString(true);
        if (keys.has(key)) {
          throw new TypeError("Trust receipt JSON contains duplicate object keys");
        }
        keys.add(key);
        skipWs();
        if (pos >= len || raw.charCodeAt(pos) !== 0x3a) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        pos += 1;
        scanValue(depth + 1);
        skipWs();
        if (pos >= len) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        const sep = raw.charCodeAt(pos);
        if (sep === 0x7d) {
          pos += 1;
          return;
        }
        if (sep !== 0x2c) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        pos += 1;
      }
    }
    if (ch === 0x5b) {
      pos += 1;
      skipWs();
      if (pos < len && raw.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return;
      }
      while (true) {
        scanValue(depth + 1);
        skipWs();
        if (pos >= len) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        const sep = raw.charCodeAt(pos);
        if (sep === 0x5d) {
          pos += 1;
          return;
        }
        if (sep !== 0x2c) {
          throw new TypeError("Trust receipt must be valid JSON");
        }
        pos += 1;
      }
    }
    if (ch === 0x22) {
      scanString(false);
      return;
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      scanNumber();
      return;
    }
    if (raw.startsWith("true", pos)) {
      pos += 4;
      return;
    }
    if (raw.startsWith("false", pos)) {
      pos += 5;
      return;
    }
    if (raw.startsWith("null", pos)) {
      pos += 4;
      return;
    }
    throw new TypeError("Trust receipt must be valid JSON");
  }

  scanValue(0);
  skipWs();
  if (pos !== len) {
    throw new TypeError("Trust receipt must be valid JSON");
  }
}

function containsR2Term(text: string): boolean {
  const lower = text.toLowerCase();
  return TRUST_RECEIPT_FORBIDDEN_TERMS.some((term) => lower.includes(term));
}

function findForbiddenTrustReceiptKey(
  value: unknown,
  seen = new WeakSet<object>(),
): string | null {
  if (value === null || typeof value !== "object") return null;
  if (seen.has(value)) return null;
  seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw new TypeError("Trust receipt arrays must be plain JSON arrays");
    }
    for (const item of value) {
      const found = findForbiddenTrustReceiptKey(item, seen);
      if (found) return found;
    }
    return null;
  }
  if (!isPlainObject(value)) {
    throw new TypeError("Trust receipt objects must be plain JSON objects");
  }
  for (const [key, child] of Object.entries(value)) {
    const normalized = key.replace(/[_-]/g, "").toLowerCase();
    if (NORMALIZED_R1_FORBIDDEN_KEYS.has(normalized)) {
      return key;
    }
    const found = findForbiddenTrustReceiptKey(child, seen);
    if (found) return found;
  }
  return null;
}

function hasForbiddenTrustReceiptTerm(
  value: unknown,
  seen = new WeakSet<object>(),
): boolean {
  if (typeof value === "string") {
    return containsR2Term(value);
  }
  if (value === null || typeof value !== "object") return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw new TypeError("Trust receipt arrays must be plain JSON arrays");
    }
    return value.some((item) => hasForbiddenTrustReceiptTerm(item, seen));
  }
  if (!isPlainObject(value)) {
    throw new TypeError("Trust receipt objects must be plain JSON objects");
  }
  for (const [key, child] of Object.entries(value)) {
    if (containsR2Term(key) || hasForbiddenTrustReceiptTerm(child, seen)) {
      return true;
    }
  }
  return false;
}

function requireNeutralBase58Key32(value: string, fieldLabel: string): void {
  if (value.length < 32 || value.length > 44) {
    throw new TypeError(`Invalid ${fieldLabel}`);
  }
  try {
    address(value);
  } catch {
    throw new TypeError(`Invalid ${fieldLabel}`);
  }
}

function requireTinfoilConfigRepo(value: string): void {
  if (
    !/^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}\/[a-zA-Z0-9_.-]{1,100}$/.test(value) ||
    [".", ".."].includes(value.split("/")[1])
  ) {
    throw new TypeError("Invalid Tinfoil configuration repository");
  }
}

function requireCanaryImageDigest(value: string): void {
  if (!/^(?:sha256:)?[a-f0-9]{64}$/.test(value)) {
    throw new TypeError("Invalid ZDR canary image digest");
  }
  const hex = value.startsWith("sha256:") ? value.slice(7) : value;
  requireDigest(hex, 64);
}

export function decodeTrustReceiptV1(input: unknown): TrustReceiptV1 {
  if (!isPlainObject(input)) {
    throw new TypeError("Trust receipt must be a JSON object");
  }
  assertPlainJsonValue(input);
  if (hasForbiddenTrustReceiptTerm(input)) {
    throw new TypeError("Trust receipt contains a disallowed non-neutral term");
  }
  const forbiddenKey = findForbiddenTrustReceiptKey(input);
  if (forbiddenKey !== null) {
    throw new TypeError(
      `Trust receipt contains disallowed privacy-sensitive key: ${forbiddenKey}`,
    );
  }

  let receipt: TrustReceiptV1;
  try {
    receipt = decodeTrustReceiptRaw(input, { onExcessProperty: "error" });
  } catch {
    throw new TypeError("Invalid trust receipt schema");
  }

  if (receipt.timestampBucket !== undefined && !isValidTimestampBucket5m(receipt.timestampBucket)) {
    throw new TypeError("Invalid 5-minute UTC timestamp bucket");
  }

  if (receipt.privacy.tier === "zde") {
    requireDigest(receipt.privacy.policyHash, 64);
    if (receipt.privacy.tlsPeerKeySha256 !== undefined) {
      requireDigest(receipt.privacy.tlsPeerKeySha256, 64);
    }
  } else if (receipt.privacy.tier === "attested-e2ee:nitro") {
    requireDigest(receipt.privacy.pcr0, 96);
    requireDigest(receipt.privacy.pcr3, 96);
    requireDigest(receipt.privacy.quoteSha256, 64);
    requireDigest(receipt.privacy.tlsPeerKeySha256, 64);
  } else {
    requireTinfoilConfigRepo(receipt.privacy.configRepo);
    requireDigest(receipt.privacy.releaseDigest, 64);
    requireDigest(receipt.privacy.quoteSha256, 64);
    requireDigest(receipt.privacy.tlsPeerKeySha256, 64);
  }

  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(receipt.registry.network)) {
    throw new TypeError("Invalid registry network identifier");
  }
  requireNeutralBase58Key32(receipt.registry.program, "registry program identifier");
  requireNeutralBase58Key32(receipt.registry.provider, "provider identifier");
  requireDigest(receipt.registry.manifestHash, 64);
  requireDigest(receipt.registry.evidenceHash, 64);

  if (receipt.registry.certifications.length > MAX_TRUST_CERTIFICATIONS) {
    throw new TypeError("Too many registry certifications");
  }
  for (const cert of receipt.registry.certifications) {
    if (!/^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,31}$/.test(cert.label)) {
      throw new TypeError("Invalid certification label identifier");
    }
    if (!Number.isSafeInteger(cert.expiresAt) || cert.expiresAt <= 0) {
      throw new TypeError("Invalid certification expiration timestamp");
    }
    requireDigest(cert.evidenceHash, 64);
  }

  if (receipt.retention.zdrCanaryImageDigest !== undefined) {
    requireCanaryImageDigest(receipt.retention.zdrCanaryImageDigest);
  }

  parseUnits(receipt.payment.costUnits);

  const serialized = JSON.stringify(receipt);
  if (containsR2Term(serialized)) {
    throw new TypeError("Serialized trust receipt contains a disallowed non-neutral term");
  }

  return receipt;
}

export function parseTrustReceiptV1(raw: string): TrustReceiptV1 {
  scanStrictReceiptJson(raw);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new TypeError("Trust receipt must be valid JSON");
  }
  return decodeTrustReceiptV1(parsed);
}

function buildFailedVerificationResult(err: unknown): TrustReceiptVerificationResult {
  const rawMessage = err instanceof Error ? err.message : "Invalid trust receipt";
  const safeMessage = containsR2Term(rawMessage)
    ? "Trust receipt failed neutral validation"
    : rawMessage;
  return {
    valid: false,
    checks: [
      {
        id: "receipt-validation",
        passed: false,
        detail: safeMessage,
      },
    ],
    errors: [safeMessage],
  };
}

function verifyDecodedTrustReceiptV1(
  receipt: TrustReceiptV1,
  options?: { readonly nowSeconds?: number },
): TrustReceiptVerificationResult {
  const hardwareAttested = receipt.privacy.tier !== "zde";
  const verificationLevel: TrustReceiptVerificationLevel = hardwareAttested
    ? "hardware-attested-tee"
    : "policy-claim-only";
  const attestationBackend =
    receipt.privacy.tier === "attested-e2ee:nitro"
      ? "nitro"
      : receipt.privacy.tier === "attested-e2ee:tinfoil"
        ? "tinfoil"
        : null;

  const expiredCertifications: string[] = [];
  const checks: TrustReceiptVerificationCheck[] = [
    {
      id: "schema-v1",
      passed: true,
      detail: "Matches untethered.trust-receipt.v1 schema with zero unknown fields.",
    },
    {
      id: "r1-anonymity",
      passed: true,
      detail: "Contains zero prompt, response, or user-identifying fields.",
    },
    {
      id: "r2-neutral-packaging",
      passed: true,
      detail: "Contains zero non-neutral ledger terminology.",
    },
    {
      id: "retention-invariants",
      passed: true,
      detail: "Declares promptStored=false, responseStored=false, cacheRetainedTokens=0.",
    },
    {
      id: "payment-invariants",
      passed: true,
      detail: "Declares contentSentToBilling=false and valid u64 costUnits.",
    },
    {
      id: "privacy-tier",
      passed: true,
      detail: hardwareAttested
        ? `Hardware-attested TEE execution claim (${receipt.privacy.tier}).`
        : "Policy-claim-only ZDE execution declaration (zde).",
    },
  ];
  const errors: string[] = [];

  if (options?.nowSeconds !== undefined) {
    if (typeof options.nowSeconds !== "number" || !Number.isFinite(options.nowSeconds)) {
      const msg = "Invalid verification reference timestamp";
      checks.push({ id: "certification-expiry", passed: false, detail: msg });
      errors.push(msg);
    } else {
      for (const cert of receipt.registry.certifications) {
        if (cert.expiresAt <= options.nowSeconds) {
          expiredCertifications.push(cert.label);
        }
      }
      if (expiredCertifications.length > 0) {
        const msg = `Expired certifications at verification timestamp: ${expiredCertifications.join(", ")}`;
        checks.push({ id: "certification-expiry", passed: false, detail: msg });
        errors.push(msg);
      } else {
        checks.push({
          id: "certification-expiry",
          passed: true,
          detail: "All declared certifications are within their validity window.",
        });
      }
    }
  }

  return {
    valid: errors.length === 0,
    schema: receipt.schema,
    verificationLevel,
    tier: receipt.privacy.tier,
    attestationBackend,
    receipt,
    claims: {
      hardwareAttested,
      zeroRetentionDeclared:
        !receipt.retention.promptStored &&
        !receipt.retention.responseStored &&
        receipt.retention.cacheRetainedTokens === 0,
      billingContentExcluded: !receipt.payment.contentSentToBilling,
      certificationCount: receipt.registry.certifications.length,
      expiredCertifications,
      paymentMode: receipt.payment.mode,
    },
    checks,
    errors,
  };
}

export function verifyTrustReceiptV1(
  input: unknown,
  options?: { readonly nowSeconds?: number },
): TrustReceiptVerificationResult {
  try {
    return verifyDecodedTrustReceiptV1(decodeTrustReceiptV1(input), options);
  } catch (err) {
    return buildFailedVerificationResult(err);
  }
}

export function verifyTrustReceiptV1Json(
  raw: string,
  options?: { readonly nowSeconds?: number },
): TrustReceiptVerificationResult {
  try {
    return verifyDecodedTrustReceiptV1(parseTrustReceiptV1(raw), options);
  } catch (err) {
    return buildFailedVerificationResult(err);
  }
}
