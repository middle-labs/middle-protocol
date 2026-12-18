import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import type { RouterCallEvidence } from "@untethered-router/client";
import {
  bucketTimestamp5m,
  decodeTrustReceiptV1,
  TRUST_RECEIPT_FORBIDDEN_TERMS,
  TRUST_RECEIPT_HEADER,
  TRUST_RECEIPT_PAYMENT_MODES,
  TRUST_RECEIPT_TEE_QUOTE_HEADER,
  TRUST_RECEIPT_V1_SCHEMA,
  type RouteManifest,
  type TrustReceiptCertification,
  type TrustReceiptPaymentMode,
  type TrustReceiptPrivacy,
  type TrustReceiptV1,
} from "@untethered-router/protocol";

export interface BridgeReceiptConfig {
  readonly paymentMode: TrustReceiptPaymentMode;
  readonly network: string;
  readonly zdrCanaryImageDigest?: string;
  readonly receiptLogPath?: string;
}

const NETWORK_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const CANARY_DIGEST_RE = /^(?:sha256:)?[a-f0-9]{64}$/;

export function parseReceiptConfigFromEnv(
  envMap: Record<string, string | undefined> = process.env,
): BridgeReceiptConfig {
  const rawMode = envMap.ROUTER_PAYMENT_MODE;
  let paymentMode: TrustReceiptPaymentMode = "direct-channel";
  if (rawMode !== undefined) {
    if (!(TRUST_RECEIPT_PAYMENT_MODES as readonly string[]).includes(rawMode)) {
      throw new Error("Invalid ROUTER_PAYMENT_MODE");
    }
    paymentMode = rawMode as TrustReceiptPaymentMode;
  }

  const rawNetwork = envMap.ROUTER_NETWORK;
  let network = "devnet";
  if (rawNetwork !== undefined) {
    const trimmed = rawNetwork.trim();
    const lower = trimmed.toLowerCase();
    if (
      !NETWORK_RE.test(trimmed) ||
      TRUST_RECEIPT_FORBIDDEN_TERMS.some((term) => lower.includes(term))
    ) {
      throw new Error("Invalid ROUTER_NETWORK");
    }
    network = trimmed;
  }

  let zdrCanaryImageDigest: string | undefined;
  const rawDigest = envMap.ROUTER_ZDR_CANARY_DIGEST;
  if (rawDigest !== undefined) {
    const trimmed = rawDigest.trim();
    const hexPart = trimmed.startsWith("sha256:") ? trimmed.slice(7) : trimmed;
    if (!CANARY_DIGEST_RE.test(trimmed) || /^0+$/.test(hexPart)) {
      throw new Error("Invalid ROUTER_ZDR_CANARY_DIGEST");
    }
    zdrCanaryImageDigest = trimmed;
  }

  let receiptLogPath: string | undefined;
  const rawLog = envMap.ROUTER_RECEIPT_LOG;
  if (rawLog !== undefined) {
    const trimmed = rawLog.trim();
    if (trimmed.length > 0) {
      receiptLogPath = trimmed;
    }
  }

  return {
    paymentMode,
    network,
    ...(zdrCanaryImageDigest !== undefined ? { zdrCanaryImageDigest } : {}),
    ...(receiptLogPath !== undefined ? { receiptLogPath } : {}),
  };
}

export class ReceiptLogSink {
  private readonly logPath: string;
  private queue: Promise<void> = Promise.resolve();

  constructor(logPath: string) {
    this.logPath = logPath;
  }

  async ensureReady(): Promise<void> {
    const info = await lstat(this.logPath).catch((err: NodeJS.ErrnoException) => {
      if (err.code === "ENOENT") return null;
      throw err;
    });
    if (info !== null && (info.isSymbolicLink() || !info.isFile())) {
      throw new Error("ROUTER_RECEIPT_LOG must be a regular file, not a symlink");
    }
    const flags =
      constants.O_WRONLY |
      constants.O_CREAT |
      constants.O_APPEND |
      (constants.O_NOFOLLOW ?? 0);
    const handle = await open(this.logPath, flags, 0o600);
    try {
      const opened = await handle.stat();
      if (!opened.isFile()) {
        throw new Error("ROUTER_RECEIPT_LOG must be a regular file");
      }
      await handle.chmod(0o600);
    } finally {
      await handle.close();
    }
  }

  appendLine(jsonLine: string): Promise<void> {
    const run = async () => {
      try {
        const info = await lstat(this.logPath).catch((err: NodeJS.ErrnoException) => {
          if (err.code === "ENOENT") return null;
          throw err;
        });
        if (info !== null && (info.isSymbolicLink() || !info.isFile())) {
          throw new Error("invalid log target");
        }
        const flags =
          constants.O_WRONLY |
          constants.O_CREAT |
          constants.O_APPEND |
          (constants.O_NOFOLLOW ?? 0);
        const handle = await open(this.logPath, flags, 0o600);
        try {
          const opened = await handle.stat();
          if (!opened.isFile()) {
            throw new Error("invalid log target");
          }
          await handle.chmod(0o600);
          await handle.writeFile(`${jsonLine}\n`, "utf8");
        } finally {
          await handle.close();
        }
      } catch {
        console.warn("Warning: failed to append trust receipt log");
      }
    };
    const next = this.queue.then(run, run);
    this.queue = next;
    return next;
  }
}

export type BuiltBridgeReceipt =
  | {
    readonly ok: true;
    readonly receipt: TrustReceiptV1;
    readonly jsonLine: string;
    readonly headerValue: string;
    readonly teeQuoteHeaderValue?: string;
  }
  | {
    readonly ok: false;
    readonly failClosed: boolean;
  };

export function buildBridgeTrustReceipt(params: {
  readonly manifest: RouteManifest;
  readonly callEvidence: RouterCallEvidence;
  readonly providerEvidenceHash: string;
  readonly certifications: readonly TrustReceiptCertification[];
  readonly config: BridgeReceiptConfig;
  readonly now?: Date | number;
}): BuiltBridgeReceipt {
  const { manifest, callEvidence, providerEvidenceHash, certifications, config, now } = params;
  const att = callEvidence.attestation;

  let privacy: TrustReceiptPrivacy;
  let teeQuoteHeaderValue: string | undefined;

  if (manifest.privacy.tier === "zde") {
    privacy = {
      tier: "zde",
      policyHash: manifest.privacy.policyHash,
      ...(att?.tlsPeerKeySha256 !== undefined ? { tlsPeerKeySha256: att.tlsPeerKeySha256 } : {}),
    };
  } else if ("backend" in manifest.privacy) {
    if (manifest.privacy.backend === "proximus") {
      if (
        !att?.quoteSha256 ||
        !att.gpuEvidenceSha256 ||
        !att.tlsPeerKeySha256 ||
        att.tlsPeerKeySha256 !== manifest.privacy.tlsSpkiSha256 ||
        att.cpu !== manifest.privacy.cpu ||
        att.measurement !== manifest.privacy.measurement ||
        att.imageDigest !== manifest.privacy.imageDigest ||
        att.manifestSha256 !== manifest.privacy.manifestSha256 ||
        att.verifierEd25519 !== manifest.privacy.verifierEd25519
      ) {
        return { ok: false, failClosed: true };
      }
      privacy = {
        tier: "attested-e2ee:proximus",
        cpu: manifest.privacy.cpu,
        measurement: manifest.privacy.measurement,
        imageDigest: manifest.privacy.imageDigest,
        manifestSha256: manifest.privacy.manifestSha256,
        verifierEd25519: manifest.privacy.verifierEd25519,
        quoteSha256: att.quoteSha256,
        gpuEvidenceSha256: att.gpuEvidenceSha256,
        tlsPeerKeySha256: att.tlsPeerKeySha256,
      };
      if (att.quoteBase64) {
        teeQuoteHeaderValue = att.quoteBase64;
      }
    } else {
      if (!att?.quoteSha256 || !att.tlsPeerKeySha256) {
        return { ok: false, failClosed: true };
      }
      privacy = {
        tier: "attested-e2ee:tinfoil",
        configRepo: manifest.privacy.configRepo,
        releaseDigest: manifest.privacy.releaseDigest,
        quoteSha256: att.quoteSha256,
        tlsPeerKeySha256: att.tlsPeerKeySha256,
      };
      if (att.quoteBase64) {
        teeQuoteHeaderValue = att.quoteBase64;
      }
    }
  } else {
    if (!att?.quoteSha256 || !att.tlsPeerKeySha256) {
      return { ok: false, failClosed: true };
    }
    privacy = {
      tier: "attested-e2ee:nitro",
      pcr0: manifest.privacy.pcr0,
      pcr3: manifest.privacy.pcr3,
      quoteSha256: att.quoteSha256,
      tlsPeerKeySha256: att.tlsPeerKeySha256,
    };
    if (att.quoteBase64) {
      teeQuoteHeaderValue = att.quoteBase64;
    }
  }

  const rawReceipt = {
    schema: TRUST_RECEIPT_V1_SCHEMA,
    timestampBucket: bucketTimestamp5m(now),
    privacy,
    registry: {
      network: config.network,
      program: callEvidence.program,
      provider: callEvidence.provider,
      manifestHash: callEvidence.manifestHash,
      evidenceHash: providerEvidenceHash,
      certifications: [...certifications],
    },
    retention: {
      promptStored: false as const,
      responseStored: false as const,
      cacheRetainedTokens: 0 as const,
      ...(config.zdrCanaryImageDigest !== undefined
        ? { zdrCanaryImageDigest: config.zdrCanaryImageDigest }
        : {}),
    },
    payment: {
      mode: config.paymentMode,
      costUnits: callEvidence.costUnits.toString(),
      contentSentToBilling: false as const,
    },
  };

  try {
    const validated = decodeTrustReceiptV1(rawReceipt);
    const jsonLine = JSON.stringify(validated);
    const headerValue = Buffer.from(jsonLine, "utf8").toString("base64url");
    return {
      ok: true,
      receipt: validated,
      jsonLine,
      headerValue,
      ...(teeQuoteHeaderValue !== undefined ? { teeQuoteHeaderValue } : {}),
    };
  } catch {
    console.warn("Warning: trust receipt validation failed");
    return { ok: false, failClosed: false };
  }
}

export function withBridgeReceiptHeaders(
  response: Response,
  receiptHeader?: string,
  teeQuoteHeader?: string,
): Response {
  const headers = new Headers(response.headers);
  headers.delete(TRUST_RECEIPT_HEADER);
  headers.delete(TRUST_RECEIPT_TEE_QUOTE_HEADER);
  if (receiptHeader !== undefined) {
    headers.set(TRUST_RECEIPT_HEADER, receiptHeader);
  }
  if (teeQuoteHeader !== undefined) {
    headers.set(TRUST_RECEIPT_TEE_QUOTE_HEADER, teeQuoteHeader);
  }
  return new Response(response.body, { status: response.status, headers });
}
