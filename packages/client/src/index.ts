import { randomUUID } from "node:crypto";
import { Cause, Effect } from "effect";
import {
  chargeFor, CUMULATIVE_HEADER, decodeManifest, decodeQuote, hashManifest, ROUTER_PATHS,
  TRUST_RECEIPT_HEADER, TRUST_RECEIPT_TEE_QUOTE_HEADER, type Quote, type RouteManifest,
} from "@untethered-router/protocol";
import { createAttestedFetch, createTinfoilFetch, routerFetch, requiredPolicy, type AttestationEvidence } from "@untethered-router/transport";

const MAX_U64 = 0xffff_ffff_ffff_ffffn;
export const PAID_PATHS = ["/v1/messages", "/v1/chat/completions", "/v1/responses"] as const;
type PaidPath = typeof PAID_PATHS[number];

export interface SpendIntent {
  network: string;
  program: string;
  channel: string;
  manifestHash: string;
  nonce: string;
  path: PaidPath;
  baseline: string;
  maxCharge: string;
  expiresAt: number;
}

export interface SignedIntent extends SpendIntent {
  pqPublicKey?: string;
  pqSalt?: string;
  pqSignature?: string;
  signature: string;
}

export interface Voucher {
  pqSignature?: string;
  cumulativeUnits: string;
  signature: string;
}

export interface BuyerWallet {
  readonly pq?: {
    readonly pqPublicKey: string;
    readonly pqSalt: string;
    signIntent(message: Uint8Array): string | Promise<string>;
    signVoucher(cumulativeUnits: bigint): string | Promise<string>;
  };
  signIntent(message: Uint8Array): Promise<Uint8Array>;
  signVoucher(cumulativeUnits: bigint): Promise<Uint8Array>;
}

/** Asked before every paid request. Resolves to a refusal reason, or `undefined` when the buyer's requirement holds. */
export interface TrustGate {
  check(): Promise<string | undefined>;
}

export interface RouterCallEvidence {
  readonly path: PaidPath;
  readonly costUnits: bigint;
  readonly cumulativeUnits: bigint;
  readonly manifestHash: string;
  readonly provider: string;
  readonly program: string;
  readonly attestation?: AttestationEvidence;
}

export interface RouterClientOptions {
  manifest: RouteManifest;
  tier: RouteManifest["privacy"]["tier"];
  network: string;
  program: string;
  channel: string;
  manifestHash: string;
  startingCumulativeUnits: bigint;
  maxChargeUnits: bigint;
  wallet: BuyerWallet;
  python?: string;
  helperPath?: string;
  /** Optional provider label requirement. Absent means no requirement. */
  trust?: TrustGate;
  onCallComplete?: (evidence: RouterCallEvidence) => void;
}

export function intentBytes(intent: SpendIntent): Uint8Array {
  return Buffer.from(JSON.stringify([
    "UNTETHERED_ROUTER_SPEND_INTENT_V2", intent.network, intent.program, intent.channel,
    intent.manifestHash, intent.nonce, intent.path, intent.baseline, intent.maxCharge, intent.expiresAt,
  ]));
}

export function asU64(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value)) throw new Error("Invalid integer amount");
  const parsed = BigInt(value);
  if (parsed > MAX_U64) throw new Error("Amount exceeds an unsigned 64-bit integer");
  return parsed;
}

export function toSignature(bytes: Uint8Array): string {
  if (bytes.byteLength !== 64) throw new Error("Invalid Ed25519 signature size");
  return Buffer.from(bytes).toString("base64");
}

const countPaths = new Set(["/v1/messages/count_tokens", "/v1/responses/input_tokens"]);
const providerEndpoint = (endpoint: string, path: string) => new URL(path, endpoint);

export interface RouterSession {
  fetch: typeof fetch;
  markDeliveryUncertain(): void;
  lastCallEvidence(): RouterCallEvidence | undefined;
}

function outputLimit(path: PaidPath, payload: unknown): number | undefined {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return undefined;
  const body = payload as Record<string, unknown>;
  const limit = path === "/v1/messages" ? body.max_tokens : path === "/v1/chat/completions"
    ? body.max_completion_tokens ?? body.max_tokens : body.max_output_tokens;
  return typeof limit === "number" && Number.isSafeInteger(limit) ? limit : undefined;
}

/**
 * The buyer's money on one channel.
 * accepted:   the last journal position the provider asserted; the next intent's baseline.
 * earned:     the start plus the charges of answers actually received. It never refills what was paid for nothing.
 * unresolved: cumulatives signed since `accepted` that the provider has not asserted yet.
 * `sign` keeps max(accepted, ...unresolved) - earned within the spend cap for the whole session.
 */
type Position = Readonly<{ accepted: bigint; earned: bigint; unresolved: readonly bigint[] }>;

class ExposureSpent extends Error {
  readonly _tag = "ExposureSpent";
}
class Diverged extends Error {
  readonly _tag = "Diverged";
}

const larger = (a: bigint, b: bigint) => (a > b ? a : b);

/** Called before `wallet.signVoucher`, so no signature exists unless the loss budget allows it. */
function sign(position: Position, cumulative: bigint, cap: bigint): Effect.Effect<Position, ExposureSpent | Error> {
  return Effect.gen(function* () {
    if (cumulative <= position.accepted) return yield* Effect.fail(new Error("A voucher must advance the position"));
    const top = position.unresolved.reduce(larger, position.accepted);
    if (larger(top, cumulative) - position.earned > cap) return yield* Effect.fail(new ExposureSpent());
    return position.unresolved.includes(cumulative) ? position
      : { ...position, unresolved: [...position.unresolved, cumulative] };
  });
}

/** Adopt a journal position only if the buyer signed it, so a provider cannot move the baseline on its own. */
function observe(position: Position, recorded: bigint): Effect.Effect<Position, Diverged> {
  return Effect.gen(function* () {
    if (recorded !== position.accepted && !position.unresolved.includes(recorded)) return yield* Effect.fail(new Diverged());
    return { ...position, accepted: recorded, unresolved: position.unresolved.filter((value) => value > recorded) };
  });
}

/** An answer arrived. `recorded - baseline` is this request's charge; earlier losses stay in accepted - earned. */
function deliver(position: Position, baseline: bigint, recorded: bigint): Effect.Effect<Position, Diverged> {
  return Effect.gen(function* () {
    const observed = yield* observe(position, recorded);
    return { ...observed, earned: position.earned + (recorded - baseline) };
  });
}

const RECONCILE = "Reconcile before retrying";

type PaidCallResult = Readonly<{
  position: Position;
  reply: Response;
  retry: boolean;
  halted: boolean;
  delivered?: Readonly<{ costUnits: bigint; cumulativeUnits: bigint }>;
}>;

/**
 * One attempt at one paid request: a voucher for the minimum charge with the prompt, then, if the provider quotes
 * more, a voucher for the quoted charge. A voucher is signed only after `sign` allows it.
 */
function paidCall(
  context: { options: RouterClientOptions; manifest: RouteManifest; transport: typeof fetch; position: Position },
  path: PaidPath,
  payload: unknown,
  signal: AbortSignal,
): Effect.Effect<PaidCallResult> {
  const { options, manifest, transport } = context;
  const { wallet, maxChargeUnits: cap } = options;
  const pq = wallet.pq;
  let position = context.position;
  const result = (reply: Response, flags: { retry?: true; halted?: true } = {}): PaidCallResult =>
    ({ position, reply, retry: false, halted: false, ...flags });
  const post = (route: string, body: unknown) => Effect.promise(() => transport(providerEndpoint(manifest.endpoint, route), {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal,
  }));
  const voucherFor = (cumulative: bigint): Effect.Effect<Voucher> => Effect.gen(function* () {
    const signed = yield* Effect.promise(() => wallet.signVoucher(cumulative));
    const voucher: Voucher = { cumulativeUnits: cumulative.toString(), signature: toSignature(signed) };
    if (pq) {
      voucher.pqSignature = yield* Effect.promise(async () => pq.signVoucher(cumulative));
      if (voucher.pqSignature.length !== 6172) throw new Error("Invalid ML-DSA-87 voucher signature");
    }
    return voucher;
  });
  const asserted = (reply: Response) => {
    const value = reply.headers.get(CUMULATIVE_HEADER);
    return value === null ? null : asU64(value);
  };

  return Effect.gen(function* () {
    const minimum = asU64(manifest.minimumCharge);
    const baseline = position.accepted;
    const first = baseline + minimum;
    const intent: SpendIntent = {
      network: options.network, program: options.program, channel: options.channel,
      manifestHash: options.manifestHash, nonce: randomUUID(), path,
      baseline: baseline.toString(), maxCharge: cap.toString(), expiresAt: Date.now() + 120_000,
    };
    const bytes = intentBytes(intent);
    const signature = toSignature(yield* Effect.promise(() => wallet.signIntent(bytes)));
    const signedIntent: SignedIntent = { ...intent, signature };
    if (pq) {
      signedIntent.pqPublicKey = pq.pqPublicKey;
      signedIntent.pqSalt = pq.pqSalt;
      signedIntent.pqSignature = yield* Effect.promise(async () => pq.signIntent(bytes));
      if (pq.pqPublicKey.length !== 3456 || !/^[a-f0-9]{64}$/.test(pq.pqSalt) || signedIntent.pqSignature.length !== 6172) {
        throw new Error("Invalid ML-DSA-87 spend intent");
      }
    }
    position = yield* sign(position, first, cap);
    const startVoucher = yield* voucherFor(first);
    const reply = yield* post(ROUTER_PATHS.start, {
      intent: signedIntent, voucher: startVoucher, payload,
    });
    const recorded = asserted(reply);
    if (recorded === null) return result(reply.ok ? failure(502, "Private inference is unavailable", path) : stripReceiptHeaders(reply));
    position = yield* observe(position, recorded);
    if (reply.status === 409) {
      return result(failure(502, "Provider payment position differs from the buyer's", path), { retry: true });
    }
    if (recorded !== first || (reply.status !== 200 && reply.status !== 202)) {
      return result(failure(502, "Provider took the minimum charge and did not answer", path));
    }
    if (reply.status === 200) {
      const answer = yield* buffered(reply);
      position = yield* deliver(position, baseline, recorded);
      return {
        position,
        reply: answer,
        retry: false,
        halted: false,
        delivered: { costUnits: recorded - baseline, cumulativeUnits: recorded },
      };
    }

    const refuse = (message: string) => result(failure(502, `${message}. The minimum charge was paid`, path));
    const priced = yield* Effect.gen(function* () {
      const quote: Quote = decodeQuote(yield* Effect.promise(() => reply.json()));
      return { quote, metered: chargeFor(manifest, quote.usage) };
    }).pipe(Effect.catchCause(() => Effect.succeed(refuse("Invalid provider quote"))));
    if (!("quote" in priced)) return priced;
    const { quote, metered } = priced;
    const limit = outputLimit(path, payload);
    if (limit !== undefined && quote.usage.output > limit) return refuse("Provider quote exceeds the requested output limit");
    if (quote.charge !== metered || quote.charge <= minimum || quote.charge > cap) {
      return refuse("Provider quote differs from channel prices or spend cap");
    }
    const final = baseline + quote.charge;
    position = yield* sign(position, final, cap);
    const finalVoucher = yield* voucherFor(final);
    const released = yield* Effect.gen(function* () {
      const answer = yield* post(ROUTER_PATHS.release, { nonce: intent.nonce, voucher: finalVoucher });
      if (answer.status !== 200 || asserted(answer) !== final) return undefined;
      return yield* buffered(answer);
    }).pipe(Effect.catchCause(() => Effect.succeed(undefined)));
    if (!released) return result(failure(502, "Provider did not release the answer. The remainder may have been paid", path));
    position = yield* deliver(position, baseline, final);
    return {
      position,
      reply: released,
      retry: false,
      halted: false,
      delivered: { costUnits: final - baseline, cumulativeUnits: final },
    };
  }).pipe(
    // catchTag cannot select these: TypeScript merges ExposureSpent | Diverged | Error into Error, which has no _tag.
    Effect.catchCause((cause) => {
      const error = Cause.squash(cause);
      return Effect.succeed(error instanceof ExposureSpent || error instanceof Diverged
        ? result(failure(409, RECONCILE, path), { halted: true })
        : result(failure(502, "Private inference is unavailable", path)));
    }),
  );
}

function stripReceiptHeaders(response: Response): Response {
  if (!response.headers.has(TRUST_RECEIPT_HEADER) && !response.headers.has(TRUST_RECEIPT_TEE_QUOTE_HEADER)) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.delete(TRUST_RECEIPT_HEADER);
  headers.delete(TRUST_RECEIPT_TEE_QUOTE_HEADER);
  return new Response(response.body, { status: response.status, headers });
}

/** Buffer the answer before the buyer's position moves, so a lost body leaves the charge unearned. */
function buffered(answer: Response): Effect.Effect<Response> {
  return Effect.gen(function* () {
    const body = yield* Effect.promise(() => answer.arrayBuffer());
    const headers = new Headers(answer.headers);
    headers.delete("content-length");
    headers.delete("content-encoding");
    headers.delete("transfer-encoding");
    headers.delete(TRUST_RECEIPT_HEADER);
    headers.delete(TRUST_RECEIPT_TEE_QUOTE_HEADER);
    return new Response(body, { status: answer.status, headers });
  });
}

export function createRouterSession(options: RouterClientOptions): RouterSession {
  if (requiredPolicy("ROUTER_REQUIRE_PQ_VOUCHERS") && !options.wallet.pq) throw new Error("Missing PQ wallet");
  const manifest = decodeManifest(options.manifest);
  const { privacy, endpoint } = manifest;
  if (privacy.tier !== options.tier) throw new Error("Provider privacy tier does not match the buyer policy");
  if (hashManifest(manifest).toString("hex") !== options.manifestHash) throw new Error("Manifest does not match the funded channel");
  asU64(String(options.startingCumulativeUnits));
  if (!asU64(String(options.maxChargeUnits))) throw new Error("Set a positive maximum charge");
  if (asU64(manifest.minimumCharge) > options.maxChargeUnits) throw new Error("Spend cap is below the provider's minimum charge");

  let lastTransportEvidence: AttestationEvidence | undefined;
  let lastEvidence: RouterCallEvidence | undefined;
  let captureAttestation = false;
  const onAttestation = (ev: AttestationEvidence) => {
    if (captureAttestation) {
      lastTransportEvidence = ev;
    }
  };

  const makeTransport = (attestationCallback?: (ev: AttestationEvidence) => void): typeof fetch => {
    if (privacy.tier === "attested-e2ee") {
      if ("backend" in privacy) {
        if (privacy.backend === "proximus") {
          throw new Error(
            "Proximus attested TEE transport requires the native Rust bridge (`untethered-router bridge`)",
          );
        }
        return createTinfoilFetch(
          {
            endpoint, configRepo: privacy.configRepo, releaseDigest: privacy.releaseDigest,
            network: options.network, program: options.program, manifestHash: options.manifestHash,
          },
          attestationCallback ? { onAttestation: attestationCallback } : undefined,
        );
      }
      return createAttestedFetch(
        {
          endpoint, pcr0: privacy.pcr0, pcr3: privacy.pcr3, network: options.network,
          program: options.program, provider: manifest.provider, manifestHash: options.manifestHash,
          python: options.python, helperPath: options.helperPath,
        },
        attestationCallback ? { onAttestation: attestationCallback } : undefined,
      );
    }
    return routerFetch;
  };

  const paidTransport = makeTransport(onAttestation);
  const nonPaidTransport = makeTransport();

  let position: Position = {
    accepted: options.startingCumulativeUnits, earned: options.startingCumulativeUnits, unresolved: [],
  };
  let busy = false;
  let halted = false;
  const requestFetch: typeof fetch = (input, init) => Effect.runPromise(Effect.gen(function* () {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === "/v1/models" && request.method === "GET") {
      const version = request.headers.get("anthropic-version");
      const resp = yield* Effect.promise(() => nonPaidTransport(providerEndpoint(endpoint, path), {
        signal: request.signal,
        headers: version === null ? undefined : { "anthropic-version": version },
      }));
      return stripReceiptHeaders(resp);
    }
    if (countPaths.has(path) && request.method === "POST") {
      const url = providerEndpoint(endpoint, path);
      const body = yield* Effect.promise(() => request.text());
      const resp = yield* Effect.promise(() => nonPaidTransport(url, {
        method: "POST", body, headers: { "content-type": "application/json" }, signal: request.signal,
      }));
      return stripReceiptHeaders(resp);
    }
    const paidPath = PAID_PATHS.find((item) => item === path);
    if (!paidPath || request.method !== "POST") return failure(404, "Unsupported endpoint", path);
    if (halted) return failure(409, RECONCILE, path);
    if (busy) return failure(409, "This channel already has an active request", path);
    busy = true;
    lastEvidence = undefined;
    return yield* Effect.gen(function* () {
      const gate = options.trust;
      if (gate) {
        const refusal = yield* Effect.tryPromise({ try: () => gate.check(), catch: () => "unreadable" }).pipe(
          Effect.catchCause(() => Effect.succeed("unreadable")),
        );
        if (refusal !== undefined) return failure(403, "Provider does not meet the buyer's label requirement", path);
      }
      const payload: unknown = yield* Effect.promise(() => request.json());
      const attempt = () => Effect.gen(function* () {
        lastTransportEvidence = undefined;
        captureAttestation = true;
        const outcome = yield* paidCall(
          { options, manifest, transport: paidTransport, position },
          paidPath,
          payload,
          request.signal,
        ).pipe(Effect.ensuring(Effect.sync(() => { captureAttestation = false; })));
        position = outcome.position;
        halted ||= outcome.halted;
        return outcome;
      });
      // The provider's journal can differ from the buyer's view; after it names a position the buyer signed, send once more.
      let outcome = yield* attempt();
      if (outcome.retry) outcome = yield* attempt();
      if (outcome.reply.status === 200 && outcome.delivered) {
        const callEvidence: RouterCallEvidence = {
          path: paidPath,
          costUnits: outcome.delivered.costUnits,
          cumulativeUnits: outcome.delivered.cumulativeUnits,
          manifestHash: options.manifestHash,
          provider: manifest.provider,
          program: options.program,
          ...(lastTransportEvidence !== undefined ? { attestation: lastTransportEvidence } : {}),
        };
        lastEvidence = callEvidence;
        options.onCallComplete?.(callEvidence);
      }
      return outcome.reply;
    }).pipe(
      Effect.catchCause(() => Effect.succeed(failure(502, "Private inference is unavailable", path))),
      Effect.ensuring(Effect.sync(() => { busy = false; })),
    );
  }));
  return {
    fetch: requestFetch,
    markDeliveryUncertain: () => { halted = true; },
    lastCallEvidence: () => lastEvidence,
  };
}

export function createRouterFetch(options: RouterClientOptions): typeof fetch {
  return createRouterSession(options).fetch;
}

function failure(status: number, message: string, path: string): Response {
  const error = { type: status === 409 ? "invalid_request_error" : "api_error", message };
  return Response.json(path === "/v1/messages" ? { type: "error", error } : { error }, {
    status, headers: { "x-should-retry": "false", "cache-control": "no-store" },
  });
}
