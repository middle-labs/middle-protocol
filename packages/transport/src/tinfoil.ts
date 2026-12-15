import { createHash } from "node:crypto";
import { sendPinned as send } from "./tls.js";
import { Effect } from "effect";
import type { AttestationEvidence, AttestedFetchOptions } from "./index.js";

export const TINFOIL_DEPLOYMENT_PATH = "/v1/router/deployment";

export type TinfoilEndpoint = Readonly<{
  endpoint: string;
  configRepo: string;
  releaseDigest: string;
  network: string;
  program: string;
  manifestHash: string;
}>;

type Verification = {
  securityVerified: boolean;
  configRepo: string;
  enclaveHost: string;
  releaseDigest: string;
  tlsPublicKey: string;
  enclaveFingerprint: string;
  quoteSha256?: string;
  attestationReport?: { format: string; body: string };
};
type Verify = (config: TinfoilEndpoint) => Promise<Verification>;
type Send = (request: Request, publicKey: string) => Promise<Response>;
const digest = /^[0-9a-f]{64}$/;
const isNonZeroDigest = (value: string) => digest.test(value) && !/^0+$/.test(value);

function verify(config: TinfoilEndpoint): Promise<Verification> {
  return Effect.runPromise(Effect.gen(function* () {
    const {
      fetchAttestationBundle,
      Verifier,
      TinfoilError,
      ConfigurationError,
    } = yield* Effect.promise(() => import("tinfoil"));
    const attempt = async (): Promise<Verification> => {
      const bundle = await fetchAttestationBundle({
        enclaveURL: config.endpoint,
        configRepo: config.configRepo !== "tinfoilsh/confidential-model-router"
          ? config.configRepo
          : undefined,
      });
      const verifier = new Verifier({ configRepo: config.configRepo });
      await verifier.verifyBundle(bundle);
      const doc = verifier.getVerificationDocument();
      if (!doc) {
        throw new Error("Tinfoil verifier did not produce a verification document");
      }
      const report = bundle.enclaveAttestationReport;
      const quoteSha256 = createHash("sha256")
        .update(report.format + report.body)
        .digest("hex");
      return {
        ...doc,
        quoteSha256,
        attestationReport: { format: report.format, body: report.body },
      };
    };
    return yield* Effect.promise(async () => {
      try {
        return await attempt();
      } catch (err) {
        if (err instanceof TinfoilError && !(err instanceof ConfigurationError)) {
          await new Promise((resolve) => setTimeout(resolve, 1000));
          return attempt();
        }
        throw err;
      }
    });
  }));
}

export function connectTinfoil(config: TinfoilEndpoint, verifyEndpoint: Verify = verify, sendRequest: Send = send) {
  const endpoint = new URL(config.endpoint);
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
      endpoint.pathname !== "/" || endpoint.search || endpoint.hash ||
      !isNonZeroDigest(config.releaseDigest) || !isNonZeroDigest(config.manifestHash)) {
    throw new TypeError("Invalid Tinfoil deployment pin");
  }
  return (signal: AbortSignal) => Effect.runPromise(Effect.gen(function* () {
    signal.throwIfAborted();
    const proof = yield* Effect.promise(() => verifyEndpoint(config));
    signal.throwIfAborted();
    if (!proof.securityVerified || proof.configRepo !== config.configRepo ||
        proof.enclaveHost !== endpoint.host || proof.releaseDigest.replace(/^sha256:/, "") !== config.releaseDigest ||
        !isNonZeroDigest(proof.tlsPublicKey) || !proof.enclaveFingerprint) {
      return yield* Effect.fail(new Error("Tinfoil deployment does not match the approved release"));
    }
    const descriptor = yield* Effect.promise(() => sendRequest(new Request(new URL(TINFOIL_DEPLOYMENT_PATH, endpoint), { signal }), proof.tlsPublicKey));
    if (!descriptor.ok) return yield* Effect.fail(new Error("Tinfoil deployment descriptor is unavailable"));
    const scope: unknown = yield* Effect.promise(() => descriptor.json());
    if (typeof scope !== "object" || scope === null ||
        !("manifestHash" in scope) || scope.manifestHash !== config.manifestHash ||
        !("network" in scope) || scope.network !== config.network ||
        !("program" in scope) || scope.program !== config.program) {
      return yield* Effect.fail(new Error("Tinfoil deployment does not match the marketplace"));
    }
    const evidenceHash = createHash("sha256").update(JSON.stringify([
      "untethered-tinfoil-admission-v1", endpoint.origin, config.configRepo, config.releaseDigest,
      config.network, config.program, config.manifestHash, proof.tlsPublicKey, proof.enclaveFingerprint,
    ])).digest("hex");
    let quoteSha256: string;
    if (proof.quoteSha256 !== undefined) {
      if (!isNonZeroDigest(proof.quoteSha256)) {
        return yield* Effect.fail(new Error("Tinfoil deployment does not match the approved release"));
      }
      quoteSha256 = proof.quoteSha256;
    } else if (proof.attestationReport !== undefined) {
      quoteSha256 = createHash("sha256")
        .update(proof.attestationReport.format + proof.attestationReport.body)
        .digest("hex");
    } else {
      quoteSha256 = isNonZeroDigest(proof.enclaveFingerprint)
        ? proof.enclaveFingerprint
        : createHash("sha256").update(proof.enclaveFingerprint).digest("hex");
    }
    const quoteBase64 = proof.attestationReport
      ? Buffer.from(JSON.stringify(proof.attestationReport), "utf8").toString("base64")
      : undefined;
    return {
      publicKey: proof.tlsPublicKey,
      evidenceHash,
      timestampMs: Date.now(),
      quoteSha256,
      tlsPeerKeySha256: proof.tlsPublicKey,
      releaseDigest: config.releaseDigest,
      configRepo: config.configRepo,
      ...(quoteBase64 !== undefined ? { quoteBase64 } : {}),
    };
  }));
}

export function createTinfoilFetch(config: TinfoilEndpoint, options?: AttestedFetchOptions): typeof fetch {
  const endpoint = new URL(config.endpoint);
  const connect = connectTinfoil(config);
  return (input, init) => Effect.runPromise(Effect.gen(function* () {
    const request = new Request(input, init);
    if (new URL(request.url).origin !== endpoint.origin) {
      return yield* Effect.fail(new Error("Request is outside the approved Tinfoil origin"));
    }
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(120_000)]);
    const { publicKey, ...evidence } = yield* Effect.promise(() => connect(signal));
    options?.onAttestation?.(evidence);
    return yield* Effect.promise(() => send(new Request(request, { signal }), publicKey));
  }));
}

export function probeTinfoilEndpoint(config: TinfoilEndpoint): Promise<AttestationEvidence> {
  return Effect.runPromise(Effect.gen(function* () {
    const { publicKey: _publicKey, ...evidence } = yield* Effect.promise(() =>
      connectTinfoil(config)(AbortSignal.timeout(25_000)),
    );
    return evidence;
  }));
}
