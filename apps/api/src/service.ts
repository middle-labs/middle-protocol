import { Cause, Effect } from "effect";
import { asU64, PAID_PATHS, type SignedIntent, type Voucher } from "@untethered-router/client";
import {
  chargeFor, CUMULATIVE_HEADER, decodeManifest, encodeQuote, hashManifest, ROUTER_PATHS, type RouteManifest,
} from "@untethered-router/protocol";
import {
  formatError, parseRequest, parseTokenCountRequest, renderModels, renderResult, renderTokenCount,
  type Dialect, type InferenceRequest, type InferenceResult,
} from "./wire.js";

export interface LocalModel {
  infer(request: InferenceRequest, signal: AbortSignal): Effect.Effect<InferenceResult, Error>;
  count(request: InferenceRequest, signal: AbortSignal): Effect.Effect<number, Error>;
}

/** The payment process refused the voucher and recorded nothing. `recorded` is set only for a journal mismatch. */
export class PaymentRefused extends Error {
  readonly _tag = "PaymentRefused";
  constructor(readonly recorded?: bigint) {
    super("Payment refused");
  }
}

/** The payment process could not be reached or did not answer: whether the voucher was recorded is unknown. */
export class PaymentUnavailable extends Error {
  readonly _tag = "PaymentUnavailable";
  constructor() {
    super("Payment status is unavailable");
  }
}

/** Verifies the buyer's intent and the channel, then journals one voucher that advances the channel by exactly `amount`. */
export interface PaymentAuthorizer {
  commit(intent: SignedIntent, amount: bigint, voucher: Voucher): Effect.Effect<void, PaymentRefused | PaymentUnavailable>;
}

export interface ServiceOptions {
  manifest: RouteManifest;
  model: LocalModel;
  payments: PaymentAuthorizer;
}

const DIALECTS: Readonly<Record<string, Dialect>> = {
  "/v1/messages": "anthropic",
  "/v1/chat/completions": "chat",
  "/v1/responses": "responses",
};
const COUNT_DIALECTS: Readonly<Record<string, Dialect>> = {
  "/v1/messages/count_tokens": "anthropic",
  "/v1/responses/input_tokens": "responses",
};

type Quoted = {
  intent: SignedIntent;
  dialect: Dialect;
  response: Response;
  charge: bigint;
  timer: ReturnType<typeof setTimeout>;
};

/** `recorded` is the journal position to report in CUMULATIVE_HEADER once the first voucher is journaled. */
class RequestError extends Error {
  readonly _tag = "RequestError";
  constructor(readonly status: number, message: string, readonly dialect: Dialect = "responses", readonly recorded?: bigint) {
    super(message);
  }
}

function object(value: unknown): Effect.Effect<Record<string, unknown>, RequestError> {
  return Effect.gen(function* () {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return yield* Effect.fail(new RequestError(400, "Expected a JSON object"));
    }
    return value as Record<string, unknown>;
  });
}

const HASH = /^[a-f0-9]{64}$/;
const ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const signatureFormat = (v: unknown) => typeof v === "string" && /^[A-Za-z0-9+/]{86}==$/.test(v) &&
  Buffer.from(v, "base64").toString("base64") === v;
const PAUSE_BASE_MS = 30_000;
const PAUSE_MAX_MS = 3_600_000;
const PAUSE_KEEP_MS = 604_800_000;
const PAUSE_LIMIT = 65_536;

function readIntent(value: unknown, manifestHash: string, now: number, minimumCharge: bigint): Effect.Effect<SignedIntent, RequestError> {
  return Effect.gen(function* () {
    const v = yield* object(value);
    const { network, program, channel, nonce, path, baseline, maxCharge, expiresAt, signature } = v;
    if (![network, program, channel].every((x) => typeof x === "string" && ADDRESS.test(x)) ||
        v.manifestHash !== manifestHash || typeof nonce !== "string" || !UUID.test(nonce) ||
        !PAID_PATHS.some((p) => p === path) || typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) ||
        expiresAt <= now || expiresAt > now + 120_500 || !signatureFormat(signature)) {
      return yield* Effect.fail(new RequestError(400, "Invalid channel spend intent"));
    }
    const { pqPublicKey, pqSalt, pqSignature } = v;
    const hasPq = pqPublicKey !== undefined || pqSalt !== undefined || pqSignature !== undefined;
    if (hasPq && (typeof pqPublicKey !== "string" || pqPublicKey.length !== 3456 ||
        typeof pqSalt !== "string" || !HASH.test(pqSalt) || typeof pqSignature !== "string" || pqSignature.length !== 6172)) {
      return yield* Effect.fail(new RequestError(400, "Invalid PQ spend intent"));
    }
    asU64(baseline);
    if (asU64(maxCharge) < minimumCharge) return yield* Effect.fail(new RequestError(400, "Invalid spend cap"));
    return { network, program, channel, nonce, path, baseline, maxCharge, expiresAt, signature, manifestHash,
      ...(hasPq && { pqPublicKey, pqSalt, pqSignature }) } as SignedIntent;
  });
}

function readVoucher(value: unknown): Effect.Effect<Voucher, RequestError> {
  return Effect.gen(function* () {
    const { cumulativeUnits, signature, pqSignature } = yield* object(value);
    asU64(cumulativeUnits);
    if (!signatureFormat(signature)) return yield* Effect.fail(new RequestError(400, "Invalid voucher signature"));
    if (pqSignature !== undefined && (typeof pqSignature !== "string" || pqSignature.length !== 6172)) {
      return yield* Effect.fail(new RequestError(400, "Invalid PQ voucher"));
    }
    return { cumulativeUnits, signature, ...(pqSignature !== undefined && { pqSignature }) } as Voucher;
  });
}

function readRelease(value: unknown): Effect.Effect<{ nonce: string; voucher: Voucher }, RequestError> {
  return Effect.gen(function* () {
    const body = yield* object(value);
    if (Object.keys(body).length !== 2 || typeof body.nonce !== "string" || !UUID.test(body.nonce)) {
      return yield* Effect.fail(new RequestError(400, "Invalid release request"));
    }
    const voucher = yield* readVoucher(body.voucher);
    return { nonce: body.nonce, voucher };
  });
}

function readInference(dialect: Dialect, payload: unknown): Effect.Effect<InferenceRequest, RequestError> {
  return Effect.try({ try: () => parseRequest(dialect, payload), catch: (cause) => cause }).pipe(
    Effect.mapError((cause) => new RequestError(400, cause instanceof Error ? cause.message : "Invalid inference request", dialect)),
  );
}

export function createProviderService(options: ServiceOptions): (request: Request) => Effect.Effect<Response> {
  const manifest = decodeManifest(options.manifest);
  const manifestHash = hashManifest(manifest).toString("hex");
  if (!HASH.test(manifestHash)) throw new Error("Invalid manifest commitment");
  const upfront = asU64(manifest.minimumCharge);
  const quoted = new Map<string, Quoted>();
  const active = new Set<string>();
  const unpaid = new Map<string, { count: number; until: number }>();
  // Free token counts share the paid ceiling, so they cannot starve channels that have paid.
  let counting = 0;

  // A channel that learns its measured usage without paying is paused for a doubling interval.
  const pause = (channel: string) => {
    const now = Date.now();
    const count = (unpaid.get(channel)?.count ?? 0) + 1;
    unpaid.delete(channel);
    if (unpaid.size >= PAUSE_LIMIT) {
      // Drop channels past the longest channel lifetime, then the pause that ends soonest.
      let soonest: string | undefined;
      let ends = Infinity;
      for (const [key, value] of unpaid) {
        if (value.until + PAUSE_KEEP_MS <= now) unpaid.delete(key);
        else if (value.until < ends) { soonest = key; ends = value.until; }
      }
      if (unpaid.size >= PAUSE_LIMIT && soonest !== undefined) unpaid.delete(soonest);
    }
    unpaid.set(channel, { count, until: now + Math.min(PAUSE_BASE_MS * 2 ** Math.min(count - 1, 7), PAUSE_MAX_MS) });
  };

  const discard = (response: Response) => void response.body?.cancel().catch(() => {});

  const expire = (entry: Quoted) => {
    quoted.delete(entry.intent.nonce);
    clearTimeout(entry.timer);
    discard(entry.response);
    active.delete(entry.intent.channel);
    pause(entry.intent.channel);
  };

  function start(request: Request): Effect.Effect<Response, RequestError> {
    return Effect.gen(function* () {
      const body = yield* object(yield* Effect.promise(() => request.json()));
      const now = Date.now();
      const intent = yield* readIntent(body.intent, manifestHash, now, upfront);
      const voucher = yield* readVoucher(body.voucher);
      const dialect = DIALECTS[intent.path];
      const baseline = asU64(intent.baseline);
      if (asU64(voucher.cumulativeUnits) !== baseline + upfront) {
        return yield* Effect.fail(new RequestError(402, "Voucher does not match the minimum charge", dialect));
      }
      const input = yield* readInference(dialect, body.payload);
      if (input.model !== manifest.model) return yield* Effect.fail(new RequestError(404, "Model is unavailable", dialect));
      if (active.has(intent.channel)) {
        return yield* Effect.fail(new RequestError(409, "This channel already has an active request", dialect));
      }
      if ((unpaid.get(intent.channel)?.until ?? 0) > now) {
        return yield* Effect.fail(new RequestError(429, "Channel is paused after an unpaid quote", dialect));
      }
      if (active.size >= 16) return yield* Effect.fail(new RequestError(429, "Provider is busy", dialect));
      active.add(intent.channel);
      let held = false;
      const journaled = Effect.gen(function* () {
        yield* Effect.suspend(() => options.payments.commit(intent, upfront, voucher)).pipe(
          Effect.catchCause((cause) => {
            const error = Cause.squash(cause);
            return Effect.fail(error instanceof PaymentRefused
              ? (error.recorded === undefined
                ? new RequestError(402, "Channel authorization or balance is unavailable", dialect)
                : new RequestError(409, "Channel journal differs from the spend intent", dialect, error.recorded))
              : new RequestError(502, "Payment status is unavailable", dialect));
          }),
        );
        // The first voucher is journaled: every reply from here on reports the journal position.
        const recorded = baseline + upfront;
        const section = Effect.gen(function* () {
          const remainingMs = Math.min(90_000, intent.expiresAt - Date.now());
          if (remainingMs <= 0) return yield* Effect.fail(new RequestError(408, "Spend intent expired", dialect, recorded));
          const signal = AbortSignal.any([request.signal, AbortSignal.timeout(remainingMs)]);
          const result = yield* options.model.infer(input, signal);
          signal.throwIfAborted();
          if (result.usage.output > input.maxOutputTokens) {
            return yield* Effect.fail(new RequestError(502, "Model exceeded the output limit", dialect, recorded));
          }
          const charge = chargeFor(manifest, result.usage);
          if (charge > asU64(intent.maxCharge)) {
            pause(intent.channel);
            return yield* Effect.fail(new RequestError(402, "Measured usage exceeds the spend cap", dialect, recorded));
          }
          const response = renderResult(dialect, input, result);
          if (charge === upfront) {
            response.headers.set(CUMULATIVE_HEADER, String(recorded));
            return response;
          }
          const milliseconds = Math.min(30_000, intent.expiresAt - Date.now());
          if (milliseconds <= 0) return yield* Effect.fail(new RequestError(408, "Spend intent expired", dialect, recorded));
          const entry = { intent, dialect, response, charge, timer: setTimeout(() => expire(entry), milliseconds) };
          entry.timer.unref();
          quoted.set(intent.nonce, entry);
          held = true;
          return Response.json(encodeQuote({ usage: result.usage, charge }), {
            status: 202, headers: { [CUMULATIVE_HEADER]: String(recorded) },
          });
        }).pipe(
          Effect.catchCause((cause) => {
            const error = Cause.squash(cause);
            return Effect.fail(error instanceof RequestError ? error : new RequestError(502, "Inference request failed", dialect, recorded));
          }),
        );
        return yield* section;
      });
      return yield* journaled.pipe(Effect.ensuring(Effect.sync(() => { if (!held) active.delete(intent.channel); })));
    });
  }

  function release(request: Request): Effect.Effect<Response, RequestError> {
    return Effect.gen(function* () {
      const { nonce, voucher } = yield* readRelease(yield* Effect.promise(() => request.json()));
      const entry = quoted.get(nonce);
      if (!entry) return yield* Effect.fail(new RequestError(409, "Quote is unavailable"));
      const { intent, charge } = entry;
      const final = asU64(intent.baseline) + charge;
      if (asU64(voucher.cumulativeUnits) !== final) {
        return yield* Effect.fail(new RequestError(402, "Voucher does not match the quote", entry.dialect));
      }
      // Drop the quote before awaiting payment, so two releases cannot consume it.
      quoted.delete(nonce);
      clearTimeout(entry.timer);
      const settled = Effect.gen(function* () {
        yield* Effect.suspend(() => options.payments.commit(intent, charge - upfront, voucher)).pipe(
          Effect.catchCause(() => {
            pause(intent.channel);
            discard(entry.response);
            return Effect.fail(new RequestError(402, "Voucher was not accepted", entry.dialect));
          }),
        );
        entry.response.headers.set(CUMULATIVE_HEADER, String(final));
        return entry.response;
      });
      return yield* settled.pipe(Effect.ensuring(Effect.sync(() => { active.delete(intent.channel); })));
    });
  }

  function response(request: Request): Effect.Effect<Response, RequestError | Error> {
    return Effect.gen(function* () {
      const path = new URL(request.url).pathname;
      const dialect = COUNT_DIALECTS[path];
      if (path === "/v1/models" && request.method === "GET") {
        return renderModels(request.headers.has("anthropic-version") ? "anthropic" : "responses", [manifest.model]);
      }
      if (request.method !== "POST") return yield* Effect.fail(new RequestError(404, "Unknown endpoint"));
      if (path === ROUTER_PATHS.start) return yield* start(request);
      if (path === ROUTER_PATHS.release) return yield* release(request);
      if (dialect) {
        const input = yield* Effect.tryPromise({ try: () => request.json(), catch: (cause) => cause }).pipe(
          Effect.flatMap((payload) => Effect.try({ try: () => parseTokenCountRequest(dialect, payload), catch: (cause) => cause })),
          Effect.mapError(() => new RequestError(400, "Invalid token count request", dialect)),
        );
        if (input.model !== manifest.model) return yield* Effect.fail(new RequestError(404, "Model is unavailable", dialect));
        if (active.size + counting >= 16) return yield* Effect.fail(new RequestError(429, "Provider is busy", dialect));
        counting++;
        const count = yield* options.model.count(input, AbortSignal.any([request.signal, AbortSignal.timeout(5_000)])).pipe(
          Effect.ensuring(Effect.sync(() => { counting--; })),
        );
        if (!Number.isSafeInteger(count) || count < 0) return yield* Effect.fail(new RequestError(502, "Invalid token count", dialect));
        return renderTokenCount(dialect, count);
      }
      if (DIALECTS[path]) {
        return yield* Effect.fail(new RequestError(402, "Paid inference requires a Router buyer session", DIALECTS[path]));
      }
      return yield* Effect.fail(new RequestError(404, "Unknown endpoint"));
    });
  }

  return (request) => response(request).pipe(
    Effect.catchCause((cause) => {
      const error = Cause.squash(cause);
      const failure = error instanceof RequestError ? error
        : new RequestError(error instanceof SyntaxError ? 400 : 502, "Inference request failed");
      const failed = formatError(failure.dialect, failure.status, failure.message);
      if (failure.recorded !== undefined) failed.headers.set(CUMULATIVE_HEADER, String(failure.recorded));
      return Effect.succeed(failed);
    }),
    Effect.map((outcome) => {
      outcome.headers.set("cache-control", "no-store");
      outcome.headers.set("x-should-retry", "false");
      return outcome;
    }),
  );
}
