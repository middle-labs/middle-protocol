import { readFile } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { hashManifest } from "@untethered-router/protocol";
import { TINFOIL_DEPLOYMENT_PATH, routerTlsOptions } from "@untethered-router/transport";
import { Effect } from "effect";
import { env, port, readManifest } from "./config.js";
import { createHttpService } from "./http.js";
import { connectPaymentService, createPaymentHandler } from "./payment-http.js";
import { createProviderService, type LocalModel } from "./service.js";
import { createProcessModel } from "./process-model.js";
import type { InferenceRequest, InferenceResult } from "./wire.js";

process.umask(0o077);
interface ModelModule {
  infer(request: InferenceRequest, signal: AbortSignal): Promise<InferenceResult>;
  count(request: InferenceRequest, signal: AbortSignal): Promise<number>;
}

function loadModelModule(path: string): Effect.Effect<LocalModel, Error> {
  return Effect.gen(function* () {
    if (!isAbsolute(path)) return yield* Effect.fail(new Error("Model module requires an absolute file path"));
    const { default: model } = (yield* Effect.promise(() => import(pathToFileURL(path).href))) as { default?: ModelModule };
    if (!model || typeof model.infer !== "function" || typeof model.count !== "function") {
      return yield* Effect.fail(new Error("Model module must export infer and count"));
    }
    const failure = (cause: unknown) => cause instanceof Error ? cause : new Error("Model module failed");
    return {
      infer: (request, signal) => Effect.tryPromise({ try: () => model.infer(request, signal), catch: failure }),
      count: (request, signal) => Effect.tryPromise({ try: () => model.count(request, signal), catch: failure }),
    } satisfies LocalModel;
  });
}

const program = Effect.gen(function* () {
  const manifest = yield* readManifest();
  const token = env("ROUTER_PAYMENT_TOKEN");
  if (process.argv[2] === "payments") {
    const { createSolanaPayments } = yield* Effect.promise(() => import("./chain.js"));
    const payments = yield* createSolanaPayments({
      manifest, rpcUrl: env("ANCHOR_PROVIDER_URL"), idl: env("MARKETPLACE_IDL"),
      database: env("ROUTER_VOUCHER_DB"),
    });
    createHttpService(createPaymentHandler(payments, token), undefined, {
      maxBodyBytes: 32 * 1024,
      requestTimeoutMs: 15_000,
    }).listen(
      port("ROUTER_PAYMENT_PORT", 5001), "127.0.0.1", () => console.log("Payment service ready"),
    );
  } else if (process.argv.length === 2) {
    const model = manifest.privacy.tier === "attested-e2ee" || process.env.ROUTER_MODEL_EXECUTABLE
      ? createProcessModel(env("ROUTER_MODEL_EXECUTABLE"))
      : (yield* loadModelModule(env("ROUTER_MODEL_MODULE")));
    const handler = createProviderService({ manifest, model, payments: connectPaymentService(env("ROUTER_PAYMENT_URL"), token) });
    if (manifest.privacy.tier === "attested-e2ee") {
      const limits = yield* Effect.promise(() => readFile("/proc/self/limits", "utf8"));
      if (!/^Max core file size\s+0\s+0\s/m.test(limits)) {
        return yield* Effect.fail(new Error("Disable core dumps before starting the enclave API"));
      }
      if ("backend" in manifest.privacy) {
        if (manifest.privacy.backend === "proximus") {
          return yield* Effect.fail(
            new Error("Proximus TEE routes must be served via `untethered-router serve --proximus` with direct TLS 1.3"),
          );
        }
        const scope = {
          network: env("ROUTER_CHAIN_GENESIS"), program: env("ROUTER_PROGRAM_ID"),
          manifestHash: hashManifest(manifest).toString("hex"),
        };
        createHttpService((request) =>
          request.method === "GET" && new URL(request.url).pathname === TINFOIL_DEPLOYMENT_PATH
            ? Effect.succeed(Response.json(scope))
            : handler(request)
        ).listen(port("ROUTER_PORT", 8080), "0.0.0.0", () => console.log("Tinfoil inference service ready"));
      } else {
        const socket = env("ROUTER_SOCKET");
        if (!isAbsolute(socket)) return yield* Effect.fail(new Error("Enclave service requires an absolute Unix socket path"));
        createHttpService(handler).listen(socket, () => console.log("Enclave inference service ready"));
      }
    } else {
      const cert = yield* Effect.promise(() => readFile(env("ROUTER_TLS_CERT")));
      const key = yield* Effect.promise(() => readFile(env("ROUTER_TLS_KEY")));
      createHttpService(handler, { cert, key, ...routerTlsOptions() }).listen(
        port("ROUTER_PORT", 8443), process.env.ROUTER_BIND_ADDRESS ?? "127.0.0.1", () => console.log("Declared ZDE inference service ready"),
      );
    }
  } else {
    return yield* Effect.fail(new Error("Unknown service"));
  }
});

await Effect.runPromise(program.pipe(Effect.catchCause(() => Effect.sync(() => {
  console.error("Router startup failed. Check the documented service configuration.");
  process.exitCode = 1;
}))));
