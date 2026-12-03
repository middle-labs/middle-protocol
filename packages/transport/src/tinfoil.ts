import { X509Certificate, createHash } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { Readable } from "node:stream";
import { checkServerIdentity } from "node:tls";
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

function send(request: Request, publicKey: string): Promise<Response> {
  return Effect.runPromise(Effect.gen(function* () {
    const body = request.body ? Buffer.from(yield* Effect.promise(() => request.arrayBuffer())) : undefined;
    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("transfer-encoding");
    headers.delete("content-length");
    if (body) headers.set("content-length", String(body.byteLength));
    const response = yield* Effect.callback<import("node:http").IncomingMessage, unknown>((resume) => {
      const outgoing = httpsRequest(request.url, {
        method: request.method, headers: Object.fromEntries(headers), signal: request.signal,
        // Never reuse a connection negotiated for another deployment pin.
        agent: false,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve: "SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024:P-384",
        ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        rejectUnauthorized: true,
        checkServerIdentity(host, certificate) {
          const identityError = checkServerIdentity(host, certificate);
          if (identityError) return identityError;
          const key = new X509Certificate(certificate.raw).publicKey.export({ type: "spki", format: "der" });
          if (createHash("sha256").update(key).digest("hex") !== publicKey) {
            return new Error("Tinfoil TLS key differs from the verified key");
          }
        },
      }, (response) => resume(Effect.succeed(response)));
      outgoing.once("error", (cause) => resume(Effect.fail(cause)));
      outgoing.end(body);
    });
    const status = response.statusCode ?? 0;
    if (status < 200 || status > 599 || (status >= 300 && status < 400)) {
      response.destroy();
      return yield* Effect.fail(new Error("Unexpected response from Tinfoil endpoint"));
    }
    const responseHeaders = new Headers();
    for (const [name, value] of Object.entries(response.headers)) {
      if (value !== undefined) responseHeaders.set(name, Array.isArray(value) ? value.join(", ") : value);
    }
    if (request.method === "HEAD" || status === 204 || status === 205) {
      response.resume();
      return new Response(null, { status, headers: responseHeaders });
    }
    return new Response(Readable.toWeb(response) as ReadableStream<Uint8Array>, { status, headers: responseHeaders });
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
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(90_000)]);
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
