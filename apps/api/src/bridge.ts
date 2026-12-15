/**
 * Local buyer REST bridge (`api:bridge`) supporting ZDE, AWS Nitro, and Tinfoil attested transport.
 * Validates `ROUTER_RECEIPT_LOG`, `ROUTER_PAYMENT_MODE`, `ROUTER_NETWORK`, and `ROUTER_ZDR_CANARY_DIGEST`,
 * and emits verified `x-untethered-trust-receipt` and optional `x-untethered-tee-quote` headers.
 */
import { asU64, createRouterSession, type RouterCallEvidence } from "@untethered-router/client";
import { CUMULATIVE_HEADER } from "@untethered-router/protocol";
import { Effect } from "effect";
import { loadBuyer } from "./chain.js";
import { env, port, readManifest } from "./config.js";
import { createHttpService } from "./http.js";
import { matchesToken } from "./payment-http.js";
import {
  buildBridgeTrustReceipt,
  parseReceiptConfigFromEnv,
  ReceiptLogSink,
  withBridgeReceiptHeaders,
} from "./receipt.js";

const program = Effect.gen(function* () {
  const manifest = yield* readManifest();
  const token = env("ROUTER_BRIDGE_TOKEN");
  if (Buffer.byteLength(token) < 24) return yield* Effect.fail(new Error("Use a random bridge token"));
  const tier = env("ROUTER_REQUIRED_TIER");
  if (tier !== "attested-e2ee" && tier !== "zde") return yield* Effect.fail(new Error("Select a privacy tier explicitly"));
  if (tier !== manifest.privacy.tier) return yield* Effect.fail(new Error("Privacy tier differs from the manifest"));
  const receiptConfig = parseReceiptConfigFromEnv();
  const receiptLog = receiptConfig.receiptLogPath ? new ReceiptLogSink(receiptConfig.receiptLogPath) : undefined;
  if (receiptLog) {
    yield* Effect.tryPromise({
      try: () => receiptLog.ensureReady(),
      catch: () => new Error("Failed to open ROUTER_RECEIPT_LOG"),
    });
  }
  const buyer = yield* loadBuyer({
    manifest, channel: env("ROUTER_CHANNEL"), keypair: env("ANCHOR_WALLET"),
    rpcUrl: env("ANCHOR_PROVIDER_URL"), idl: env("MARKETPLACE_IDL"),
    cumulativeUnits: process.env.ROUTER_CUMULATIVE !== undefined ? asU64(process.env.ROUTER_CUMULATIVE) : undefined,
    requiredLabels: process.env.ROUTER_REQUIRED_LABELS,
  });
  let lastCompletedCall: RouterCallEvidence | undefined;
  const router = createRouterSession({
    ...buyer,
    manifest,
    tier,
    maxChargeUnits: asU64(env("ROUTER_MAX_CHARGE")),
    python: process.env.PYTHON,
    onCallComplete(callEvidence) {
      lastCompletedCall = callEvidence;
    },
  });
  let active = false;
  createHttpService((request, observeDelivery) => Effect.gen(function* () {
    if (!matchesToken(request.headers.get("authorization"), `Bearer ${token}`) &&
        !matchesToken(request.headers.get("x-api-key"), token)) return new Response(null, { status: 401 });
    if (active) return new Response(null, { status: 409, headers: { "x-should-retry": "false" } });
    active = true;
    let charged = false;
    observeDelivery((sent) => {
      if (!sent && charged) router.markDeliveryUncertain();
      active = false;
    });
    lastCompletedCall = undefined;
    const response = yield* Effect.promise(() => router.fetch(request));
    charged = response.ok && response.headers.has(CUMULATIVE_HEADER);
    const completedCall = lastCompletedCall;
    if (response.status !== 200 || completedCall === undefined) {
      return withBridgeReceiptHeaders(response);
    }
    const certifications = yield* Effect.promise(() => buyer.readCertifications());
    const built = buildBridgeTrustReceipt({
      manifest,
      callEvidence: completedCall,
      providerEvidenceHash: buyer.providerEvidenceHash,
      certifications,
      config: receiptConfig,
    });
    if (!built.ok) {
      if (built.failClosed) {
        return Response.json(
          { error: { type: "api_error", message: "Private inference is unavailable" } },
          { status: 502, headers: { "x-should-retry": "false", "cache-control": "no-store" } },
        );
      }
      return withBridgeReceiptHeaders(response);
    }
    if (receiptLog) {
      yield* Effect.promise(() => receiptLog.appendLine(built.jsonLine));
    }
    return withBridgeReceiptHeaders(response, built.headerValue, built.teeQuoteHeaderValue);
  }), undefined, {
    maxBodyBytes: 8 * 1024 * 1024,
    requestTimeoutMs: 45_000,
  }).listen(port("ROUTER_BRIDGE_PORT", 8787), "127.0.0.1", () => console.log("Buyer REST bridge ready"));
});

await Effect.runPromise(program.pipe(Effect.catchCause(() => Effect.sync(() => {
  console.error("Buyer bridge startup failed. Check the channel, wallet and privacy configuration.");
  process.exitCode = 1;
}))));
