import { timingSafeEqual } from "node:crypto";
import { Cause, Effect } from "effect";
import { asU64, type SignedIntent, type Voucher } from "@untethered-router/client";
import { routerFetch } from "@untethered-router/transport";
import type { HttpHandler } from "./http.js";
import { PaymentRefused, PaymentUnavailable, type PaymentAuthorizer } from "./service.js";

export function matchesToken(received: string | null, wanted: string): boolean {
  const expected = Buffer.from(wanted);
  const actual = Buffer.from(received ?? "");
  return expected.byteLength === actual.byteLength && timingSafeEqual(actual, expected);
}

export function createPaymentHandler(authorizer: PaymentAuthorizer, token: string): HttpHandler {
  if (Buffer.byteLength(token) < 24) throw new Error("Use a random payment service token");
  const commit = (request: Request) => Effect.gen(function* () {
    const { intent, amount, voucher } = yield* Effect.promise(() => request.json() as Promise<{
      intent: SignedIntent; amount?: string; voucher?: Voucher;
    }>);
    if (!voucher) return new Response(null, { status: 400 });
    yield* authorizer.commit(intent, asU64(amount), voucher);
    return new Response(null, { status: 204 });
  }).pipe(Effect.catchCause((cause) => {
    const error = Cause.squash(cause);
    return Effect.succeed(error instanceof PaymentRefused && error.recorded !== undefined
      ? Response.json({ recorded: String(error.recorded) }, { status: 409 })
      : new Response(null, { status: 402 }));
  }));
  return (request) => Effect.gen(function* () {
    if (!matchesToken(request.headers.get("authorization"), `Bearer ${token}`)) {
      return new Response(null, { status: 401 });
    }
    const path = new URL(request.url).pathname;
    if (request.method !== "POST" || path !== "/commit") return new Response(null, { status: 404 });
    return yield* commit(request);
  });
}

export function connectPaymentService(endpoint: string, token: string): PaymentAuthorizer {
  if (Buffer.byteLength(token) < 24) throw new Error("Use a random payment service token");
  const base = new URL(endpoint);
  if (base.username || base.password || (base.protocol !== "https:" &&
      !(base.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname)))) {
    throw new Error("Payment service requires HTTPS or a loopback relay");
  }
  return {
    commit(intent, amount, voucher) {
      return Effect.gen(function* () {
        const response = yield* Effect.tryPromise({
          try: () => routerFetch(new URL("/commit", base), {
            method: "POST",
            headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
            body: JSON.stringify({ intent, amount: String(amount), voucher }),
            signal: AbortSignal.timeout(8_000),
            redirect: "error",
          }),
          catch: () => new PaymentUnavailable(),
        });
        if (response.status === 409) {
          const body = yield* Effect.tryPromise({
            try: () => response.json() as Promise<{ recorded: unknown }>,
            catch: () => new PaymentUnavailable(),
          });
          const recorded = yield* Effect.try({ try: () => asU64(body.recorded), catch: () => new PaymentUnavailable() });
          return yield* Effect.fail(new PaymentRefused(recorded));
        }
        if (!response.ok) return yield* Effect.fail(new PaymentRefused());
      });
    },
  };
}
