import { AnchorProvider, Program } from "@anchor-lang/core";
import { address, createKeyPairSignerFromBytes, createNoopSigner, getPublicKeyFromAddress, signBytes } from "@solana/kit";
import { readFile } from "node:fs/promises";
import { Cause, Effect } from "effect";
import { asU64, intentBytes, type BuyerWallet, type SignedIntent, type TrustGate, type Voucher } from "@untethered-router/client";
import { hashManifest, proximusAdmissionHash, zdeAdmissionHash, type RouteManifest, type TrustReceiptCertification } from "@untethered-router/protocol";
import { judgeIncrement } from "./increment.js";
import { PaymentRefused, type PaymentAuthorizer } from "./service.js";

type Channel = {
  buyer: string; provider: string; deposit: bigint; settled: bigint;
  expiresAt: bigint; channelId: Uint8Array; manifestHash: Uint8Array;
};

type TrustGrant = {
  name: string;
  expiresAt: bigint;
  current: boolean;
  lapsed: boolean;
  voided: boolean;
  evidenceHash: string;
};

type LegacyManifest = RouteManifest & { hash: Buffer; admissionHash?: Buffer };
const { fetchPaidContext, checkChannel, voucherMessage, verifyVoucher, parseLabelPolicy, fetchTrust, checkLabels } = await import(new URL(
  "../../../offchain/marketplace.mjs", import.meta.url,
).href) as {
  fetchPaidContext(program: Program, channel: string, manifest: LegacyManifest, expectedChainGenesis?: string): Promise<[unknown, { evidenceHash: Uint8Array | readonly number[] }, Channel, unknown]>;
  checkChannel(config: unknown, record: unknown, state: Channel, manifest: LegacyManifest, now: bigint): void;
  voucherMessage(chainGenesis: string, program: string, channel: string, incarnation: Uint8Array, cumulative: bigint): Uint8Array;
  verifyVoucher(chainGenesis: string, program: string, channel: string, state: Channel, cumulative: bigint, signature: Buffer): Promise<boolean>;
  parseLabelPolicy(text: string): readonly string[];
  fetchTrust(program: Program, provider: string): Promise<{ labels: readonly TrustGrant[] }>;
  checkLabels(labels: readonly { name: string }[], required: readonly string[], now: number): { ok: true } | { ok: false; unmet: readonly { label: string; reason: string }[] };
};
const { loadPqSigner, requirePqVouchers, verifyPqPayment } = await import(new URL(
  "../../../offchain/pq-voucher.mjs", import.meta.url,
).href) as {
  loadPqSigner(network: string): Promise<{ bind(program: string, channel: string, state: Channel): BuyerWallet["pq"] } | undefined>;
  requirePqVouchers(): boolean;
  verifyPqPayment(network: string, program: string, channel: string, state: Channel, voucher: Voucher,
    required: boolean, intent: SignedIntent, bytes: Uint8Array): boolean;
};
const { openVoucherStore } = await import(new URL("../../../offchain/authorizer.mjs", import.meta.url).href) as {
  openVoucherStore(path: string): {
    latest(network: string, program: string, channel: string): Voucher | null;
    accept(network: string, program: string, channel: string, voucher: Voucher, settled: bigint, amount: bigint): boolean;
  };
};

interface ChainOptions {
  rpcUrl: string;
  idl: string;
  manifest: RouteManifest;
}

const chainError = (cause: unknown) => cause instanceof Error ? cause : new Error("Chain connection failed");

const TRUST_TTL_MS = 30_000;
const MAX_SAFE_EXPIRES_AT = BigInt(Number.MAX_SAFE_INTEGER);
const RECEIPT_LABEL_RE = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,31}$/;
const NONZERO_DIGEST_RE = /^[a-f0-9]{64}$/;

export function toActiveCertifications(
  labels: readonly TrustGrant[],
  nowSec: number = Math.floor(Date.now() / 1000),
): TrustReceiptCertification[] {
  const nowBig = BigInt(nowSec);
  const out: TrustReceiptCertification[] = [];
  for (const label of labels) {
    if (!label.current || label.lapsed || label.voided) continue;
    if (label.expiresAt <= nowBig || label.expiresAt <= 0n || label.expiresAt > MAX_SAFE_EXPIRES_AT) continue;
    if (!RECEIPT_LABEL_RE.test(label.name)) continue;
    if (!NONZERO_DIGEST_RE.test(label.evidenceHash) || /^0+$/.test(label.evidenceHash)) continue;
    out.push({
      label: label.name,
      expiresAt: Number(label.expiresAt),
      evidenceHash: label.evidenceHash,
    });
  }
  return out;
}

export function createCertificationsReader(
  read: () => Promise<{ labels: readonly TrustGrant[] }>,
  initialLabels?: readonly TrustGrant[],
  clock: () => number = Date.now,
): () => Promise<readonly TrustReceiptCertification[]> {
  const active = (certs: readonly TrustReceiptCertification[], nowMs: number) => {
    const nowSec = Math.floor(nowMs / 1000);
    return certs.filter((cert) => cert.expiresAt > nowSec);
  };
  const cacheUntil = (certs: readonly TrustReceiptCertification[], nowMs: number) => {
    let until = nowMs + TRUST_TTL_MS;
    for (const cert of certs) {
      const expMs = cert.expiresAt * 1000;
      if (Number.isFinite(expMs) && expMs < until) until = expMs;
    }
    return until;
  };
  let cached: { until: number; certs: TrustReceiptCertification[] } | undefined =
    initialLabels !== undefined
      ? (() => {
        const nowMs = clock();
        const certs = toActiveCertifications(initialLabels, Math.floor(nowMs / 1000));
        return { until: cacheUntil(certs, nowMs), certs };
      })()
      : undefined;
  let pending: Promise<readonly TrustReceiptCertification[]> | undefined;
  return async () => {
    const nowMs = clock();
    if (cached && nowMs < cached.until) {
      return active(cached.certs, nowMs);
    }
    if (!pending) {
      pending = read()
        .then((view) => {
          const ts = clock();
          const certs = toActiveCertifications(view.labels, Math.floor(ts / 1000));
          cached = { until: cacheUntil(certs, ts), certs };
          return certs;
        })
        .catch(() => {
          const ts = clock();
          return cached ? active(cached.certs, ts) : [];
        })
        .finally(() => {
          pending = undefined;
        });
    }
    return pending;
  };
}

/** The buyer's label gate: re-reads the provider's labels at most every 30 seconds, fails closed, never caches a failure. */
export function createTrustGate(
  read: () => Promise<{ labels: readonly { name: string }[] }>,
  required: readonly string[],
  clock: () => number = Date.now,
): TrustGate {
  let cached: { at: number; refusal: string | undefined } | undefined;
  let pending: Promise<string | undefined> | undefined;
  const refresh = async (): Promise<string | undefined> => {
    try {
      const verdict = checkLabels((await read()).labels, required, Math.floor(clock() / 1000));
      const refusal = verdict.ok ? undefined : verdict.unmet.map(({ label, reason }) => `${label} (${reason})`).join(", ");
      cached = { at: clock(), refusal };
      return refusal;
    } catch {
      cached = undefined;
      return "Provider labels could not be read";
    } finally {
      pending = undefined;
    }
  };
  return {
    check() {
      if (cached && clock() - cached.at < TRUST_TTL_MS) return Promise.resolve(cached.refusal);
      pending ??= refresh();
      return pending;
    },
  };
}

function connect(options: ChainOptions) {
  return Effect.gen(function* () {
    const rpc = new URL(options.rpcUrl);
    if (rpc.protocol !== "https:" && !(rpc.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(rpc.hostname))) {
      return yield* Effect.fail(new Error("Solana RPC must use HTTPS or local HTTP"));
    }
    const provider = new AnchorProvider(rpc.href, createNoopSigner(address("11111111111111111111111111111111")));
    const idl: unknown = JSON.parse(yield* Effect.tryPromise({ try: () => readFile(options.idl, "utf8"), catch: chainError }));
    const program = new Program(idl, provider);
    const network = yield* Effect.tryPromise({
      try: () => provider.rpc.getGenesisHash().send({ abortSignal: AbortSignal.timeout(8000) }),
      catch: chainError,
    });
    const manifest: LegacyManifest = {
      ...options.manifest, hash: hashManifest(options.manifest),
      admissionHash: options.manifest.privacy.tier === "zde"
        ? zdeAdmissionHash(options.manifest)
        : "backend" in options.manifest.privacy && options.manifest.privacy.backend === "proximus"
          ? proximusAdmissionHash(options.manifest)
          : undefined,
    };
    return { program, network, manifest };
  });
}

export function createSolanaPayments(options: ChainOptions & { database: string }): Effect.Effect<PaymentAuthorizer, Error> {
  return Effect.gen(function* () {
    const { program, network, manifest } = yield* connect(options);
    const required = requirePqVouchers();
    const store = openVoucherStore(options.database);
    const check = (intent: SignedIntent) => Effect.gen(function* () {
      if (intent.network !== network || intent.program !== program.address || intent.manifestHash !== manifest.hash.toString("hex") ||
          intent.expiresAt <= Date.now()) return yield* Effect.fail(new PaymentRefused());
      const channel = address(intent.channel);
      const [config, record, state] = yield* Effect.promise(() => fetchPaidContext(program, channel, manifest, network));
      checkChannel(config, record, state, manifest, BigInt(Math.floor(Date.now() / 1000)));
      const buyerKey = yield* Effect.promise(() => getPublicKeyFromAddress(address(state.buyer)));
      const valid = yield* Effect.promise(() => crypto.subtle.verify("Ed25519", buyerKey,
        Uint8Array.from(Buffer.from(intent.signature, "base64")), Uint8Array.from(intentBytes(intent))));
      if (!valid) return yield* Effect.fail(new PaymentRefused());
      return { state, channel };
    });
    const journal = (channel: string, settled: bigint) => {
      const latest = store.latest(network, program.address, channel);
      const recorded = latest ? asU64(latest.cumulativeUnits) : 0n;
      return recorded > settled ? recorded : settled;
    };
    const authorizer: PaymentAuthorizer = {
      commit(intent, amount, voucher) {
        return Effect.gen(function* () {
          const { state, channel } = yield* check(intent);
          const cumulative = asU64(voucher.cumulativeUnits);
          verifyPqPayment(network, program.address, channel, state, voucher, required, intent, intentBytes(intent));
          const verdict = judgeIncrement({
            baseline: asU64(intent.baseline), maxCharge: asU64(intent.maxCharge), amount, cumulative,
            paid: journal(channel, state.settled), deposit: state.deposit,
          });
          if (!verdict.ok) return yield* Effect.fail(new PaymentRefused(verdict.recorded));
          if (!(yield* Effect.promise(() => verifyVoucher(network, program.address, channel, state, cumulative, Buffer.from(voucher.signature, "base64"))))) {
            return yield* Effect.fail(new PaymentRefused());
          }
          if (!store.accept(network, program.address, channel, voucher, state.settled, amount)) {
            return yield* Effect.fail(new PaymentRefused(journal(channel, state.settled)));
          }
        }).pipe(Effect.catchCause((cause) => {
          const error = Cause.squash(cause);
          return Effect.fail(error instanceof PaymentRefused ? error : new PaymentRefused());
        }));
      },
    };
    return authorizer;
  });
}

export function loadBuyer(options: ChainOptions & {
  channel: string; keypair: string; cumulativeUnits?: bigint; requiredLabels?: string
}) {
  return Effect.gen(function* () {
    const { program, network, manifest } = yield* connect(options);
    const channel = address(options.channel);
    const [config, record, state] = yield* Effect.tryPromise({ try: () => fetchPaidContext(program, channel, manifest, network), catch: chainError });
    checkChannel(config, record, state, manifest, BigInt(Math.floor(Date.now() / 1000)));
    const providerEvidenceHash = Buffer.from(record.evidenceHash).toString("hex");
    const values: unknown = JSON.parse(yield* Effect.tryPromise({ try: () => readFile(options.keypair, "utf8"), catch: chainError }));
    if (!Array.isArray(values) || values.length !== 64 || values.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return yield* Effect.fail(new Error("Invalid buyer keypair"));
    }
    const key = Uint8Array.from(values);
    values.fill(0);
    const signer = yield* Effect.tryPromise({ try: () => createKeyPairSignerFromBytes(key), catch: chainError }).pipe(
      Effect.ensuring(Effect.sync(() => { key.fill(0); })),
    );
    if (signer.address !== state.buyer) return yield* Effect.fail(new Error("Wallet does not own the channel"));
    const startingCumulativeUnits = options.cumulativeUnits ?? state.settled;
    if (startingCumulativeUnits < state.settled || startingCumulativeUnits > state.deposit) {
      return yield* Effect.fail(new Error("Invalid reconciled balance"));
    }
    const required = options.requiredLabels ? parseLabelPolicy(options.requiredLabels) : [];
    const readTrust = () => fetchTrust(program, manifest.provider);
    let initialLabels: readonly TrustGrant[] | undefined;
    let trust: TrustGate | undefined;
    if (required.length) {
      const now = Math.floor(Date.now() / 1000);
      const initialTrust = yield* Effect.tryPromise({ try: readTrust, catch: chainError });
      const verdict = checkLabels(initialTrust.labels, required, now);
      if (!verdict.ok) {
        return yield* Effect.fail(new Error(`Provider does not hold the required labels: ${verdict.unmet.map(({ label, reason }) => `${label} (${reason})`).join(", ")}`));
      }
      initialLabels = initialTrust.labels;
      trust = createTrustGate(readTrust, required);
    } else {
      const initialTrust = yield* Effect.tryPromise({ try: readTrust, catch: chainError }).pipe(
        Effect.catchCause(() => Effect.succeed(undefined)),
      );
      initialLabels = initialTrust?.labels;
    }
    const readCertifications = createCertificationsReader(readTrust, initialLabels);
    const pq = yield* Effect.tryPromise({
      try: async () => (await loadPqSigner(network))?.bind(program.address, channel, state), catch: chainError,
    });
    const wallet: BuyerWallet = {
      ...(pq && { pq }),
      signIntent: (message) => signBytes(signer.keyPair.privateKey, message),
      signVoucher(cumulative) {
        if (cumulative <= state.settled || cumulative > state.deposit) throw new Error("Voucher exceeds channel funds");
        return signBytes(signer.keyPair.privateKey, voucherMessage(network, program.address, channel, state.channelId, cumulative));
      },
    };
    return {
      wallet,
      network,
      channel,
      program: program.address,
      manifestHash: manifest.hash.toString("hex"),
      providerEvidenceHash,
      readCertifications,
      startingCumulativeUnits,
      ...(trust ? { trust } : {}),
    };
  });
}
