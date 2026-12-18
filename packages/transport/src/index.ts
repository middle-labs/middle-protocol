import { Effect } from "effect";
import { spawn } from "node:child_process";
import { requiredPolicy } from "./tls.js";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

export { routerFetch, routerTlsOptions, requiredPolicy } from "./tls.js";
export { createTinfoilFetch, probeTinfoilEndpoint, TINFOIL_DEPLOYMENT_PATH } from "./tinfoil.js";
export type { TinfoilEndpoint } from "./tinfoil.js";

export type AttestedEndpoint = Readonly<{
  endpoint: string;
  pcr0: string;
  pcr3: string;
  network: string;
  program: string;
  provider: string;
  manifestHash: string;
  python?: string;
  helperPath?: string;
}>;

export type AttestationEvidence = Readonly<{
  evidenceHash: string;
  timestampMs: number;
  quoteSha256?: string;
  gpuEvidenceSha256?: string;
  tlsPeerKeySha256?: string;
  pcr0?: string;
  pcr3?: string;
  releaseDigest?: string;
  configRepo?: string;
  cpu?: "sev-snp" | "tdx";
  measurement?: string;
  imageDigest?: string;
  manifestSha256?: string;
  verifierEd25519?: string;
  quoteBase64?: string;
}>;

export type AttestationCallback = (evidence: AttestationEvidence) => void;

export type AttestedFetchOptions = Readonly<{
  onAttestation?: AttestationCallback;
}>;

type NativeAddon = Readonly<{
  probeAttestedEndpoint(configJson: string): Promise<string>;
  attestedHttpRequest(
    configJson: string,
    method: string,
    path: string,
    headersJson: string,
    body: Buffer,
  ): Promise<{ status: number; headersJson: string; body: Buffer; evidenceJson?: string }>;
  hashManifest(manifestJson: string): string;
}>;

const BODY_LIMIT = 8 * 1024 * 1024 + 64 * 1024;
const HEADER_LIMIT = 64 * 1024;
const RESPONSE_LIMIT = 16 * 1024 * 1024;
const TIME_LIMIT = 135_000;
const FORWARDED_METHODS = new Set(["GET", "HEAD", "POST", "DELETE", "OPTIONS"]);
const EXCLUDED_HEADERS = new Set([
  "accept-encoding", "connection", "content-length", "expect", "host", "keep-alive",
  "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
  "transfer-encoding", "upgrade",
]);

let cachedAddon: NativeAddon | null | undefined;

export function loadNativeTransport(): NativeAddon | null {
  if (cachedAddon !== undefined) return cachedAddon;
  const require = createRequire(import.meta.url);
  const candidates = [
    process.env.UNTETHERED_TRANSPORT_ADDON,
    fileURLToPath(new URL("../native/untethered_transport.node", import.meta.url)),
  ].filter((p): p is string => Boolean(p));
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    try {
      cachedAddon = require(candidate) as NativeAddon;
      return cachedAddon;
    } catch {
      // Fall through to binary / Python helper if native addon fails to load.
    }
  }
  cachedAddon = null;
  return null;
}

function approvedOrigin(config: AttestedEndpoint): URL {
  const endpoint = new URL(config.endpoint);
  if (
    endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
    endpoint.pathname !== "/" || endpoint.search || endpoint.hash
  ) {
    throw new TypeError("Attested endpoints require an HTTPS origin");
  }
  for (const pcr of [config.pcr0, config.pcr3]) {
    if (!/^[a-f0-9]{96}$/i.test(pcr) || /^0+$/.test(pcr)) throw new TypeError("Invalid enclave PCR");
  }
  if (!isNonZeroHex(config.manifestHash, 64)) throw new TypeError("Invalid manifest hash");
  return endpoint;
}

function nativeConfigJson(config: AttestedEndpoint, endpoint: URL): string {
  return JSON.stringify({
    endpoint: endpoint.origin,
    pcr0: config.pcr0,
    pcr3: config.pcr3,
    network: config.network,
    program: config.program,
    provider: config.provider,
    manifestHash: config.manifestHash,
  });
}

function defaultRustBinary(): string | null {
  const candidates = [
    process.env.UNTETHERED_NITRO_BIN,
    fileURLToPath(new URL("../../../target/release/untethered-nitro", import.meta.url)),
    fileURLToPath(new URL("../../../target/debug/untethered-nitro", import.meta.url)),
  ].filter((p): p is string => Boolean(p));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function defaultHelper(): string {
  const installed = fileURLToPath(new URL("../python/attested_http.py", import.meta.url));
  if (existsSync(installed)) return installed;
  return fileURLToPath(new URL("../../../offchain/attested_http.py", import.meta.url));
}

function startHelper(config: AttestedEndpoint, endpoint: URL, signal: AbortSignal, probe: boolean) {
  const commonArgs = [
    "--endpoint", endpoint.origin,
    "--pcr0", config.pcr0, "--pcr3", config.pcr3,
    "--network", config.network, "--program", config.program, "--provider", config.provider,
    "--manifest-hash", config.manifestHash,
  ];
  if (probe) commonArgs.push("--probe");

  const useCustom = config.helperPath !== undefined || config.python !== undefined;
  const rustBin = useCustom ? null : defaultRustBinary();
  if (!rustBin && requiredPolicy("ROUTER_TLS_REQUIRE_PQ")) {
    throw new Error("Strict Nitro transport requires the native transport or Rust helper");
  }
  const [command, args] = rustBin
    ? [rustBin, commonArgs]
    : [
      config.python ?? process.env.UNTETHERED_PYTHON ?? "python3",
      [config.helperPath ?? defaultHelper(), ...commonArgs],
    ];

  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "ignore"],
    signal,
  });
  const exit = new Promise<number | null>((resolve) => {
    child.once("error", () => resolve(null));
    child.once("close", resolve);
  });
  child.stdin.on("error", () => {});
  return { child, exit };
}

function readRequestBody(request: Request): Effect.Effect<Buffer, RangeError> {
  const body = request.body;
  if (body === null) return Effect.succeed(Buffer.alloc(0));
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  return Effect.gen(function* () {
    const active = body.getReader();
    reader = active;
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (;;) {
      const { value, done } = yield* Effect.promise(() => active.read());
      if (done) return Buffer.concat(chunks, length);
      length += value.byteLength;
      if (length > BODY_LIMIT) {
        void active.cancel().catch(() => {});
        return yield* Effect.fail(new RangeError("Attested request body exceeds maximum size"));
      }
      chunks.push(value);
    }
  }).pipe(Effect.ensuring(Effect.sync(() => { reader?.releaseLock(); })));
}

function unavailable(): Error {
  return new Error("Attested HTTPS transport failed");
}

function readHeader(iterator: AsyncIterator<Buffer>): Effect.Effect<[unknown, Buffer], Error> {
  return Effect.gen(function* () {
    let prefix: Buffer = Buffer.alloc(0);
    for (;;) {
      const { value, done } = yield* Effect.promise(() => iterator.next());
      if (done) return yield* Effect.fail(unavailable());
      const delimiter = value.indexOf(10);
      const headerBytes = delimiter < 0 ? value : value.subarray(0, delimiter);
      if (prefix.length + headerBytes.length > HEADER_LIMIT) return yield* Effect.fail(unavailable());
      prefix = Buffer.concat([prefix, headerBytes]);
      if (delimiter >= 0) {
        const header: [unknown, Buffer] = [JSON.parse(prefix.toString("utf8")) as unknown, value.subarray(delimiter + 1)];
        return header;
      }
    }
  });
}

function responseMetadata(raw: unknown): Effect.Effect<{ status: number; headers: Headers; evidence?: AttestationEvidence }, Error> {
  return Effect.gen(function* () {
    if (typeof raw !== "object" || raw === null || !("status" in raw) || !("headers" in raw) ||
      typeof raw.status !== "number" || !Number.isInteger(raw.status) ||
      raw.status < 200 || raw.status > 599 || (raw.status >= 300 && raw.status < 400) ||
      !Array.isArray(raw.headers)) {
      return yield* Effect.fail(unavailable());
    }
    const headers = new Headers();
    for (const header of raw.headers as unknown[]) {
      if (!Array.isArray(header) || header.length !== 2 ||
        typeof header[0] !== "string" || typeof header[1] !== "string") {
        return yield* Effect.fail(unavailable());
      }
      headers.append(header[0], header[1]);
    }
    if ("evidence" in raw && raw.evidence !== undefined) {
      const evidence = validateEvidence(raw.evidence);
      if (!evidence) return yield* Effect.fail(unavailable());
      return { status: raw.status, headers, evidence };
    }
    return { status: raw.status, headers };
  });
}

function isNonZeroHex(value: unknown, length: number, caseInsensitive = false): value is string {
  if (typeof value !== "string" || value.length !== length) return false;
  const re = caseInsensitive ? /^[0-9a-f]+$/i : /^[0-9a-f]+$/;
  return re.test(value) && !/^0+$/.test(value);
}

export function validateEvidence(raw: unknown): AttestationEvidence | null {
  if (typeof raw !== "object" || raw === null ||
    !("evidenceHash" in raw) || !("timestampMs" in raw) ||
    !isNonZeroHex(raw.evidenceHash, 64) ||
    typeof raw.timestampMs !== "number" || !Number.isSafeInteger(raw.timestampMs)) {
    return null;
  }
  const rec = raw as Record<string, unknown>;
  let quoteSha256: string | undefined;
  let gpuEvidenceSha256: string | undefined;
  let tlsPeerKeySha256: string | undefined;
  let pcr0: string | undefined;
  let pcr3: string | undefined;
  let releaseDigest: string | undefined;
  let configRepo: string | undefined;
  let cpu: "sev-snp" | "tdx" | undefined;
  let measurement: string | undefined;
  let imageDigest: string | undefined;
  let manifestSha256: string | undefined;
  let verifierEd25519: string | undefined;
  let quoteBase64: string | undefined;

  if (rec.quoteSha256 !== undefined) {
    if (!isNonZeroHex(rec.quoteSha256, 64)) return null;
    quoteSha256 = rec.quoteSha256;
  }
  if (rec.gpuEvidenceSha256 !== undefined) {
    if (!isNonZeroHex(rec.gpuEvidenceSha256, 64)) return null;
    gpuEvidenceSha256 = rec.gpuEvidenceSha256;
  }
  if (rec.tlsPeerKeySha256 !== undefined) {
    if (!isNonZeroHex(rec.tlsPeerKeySha256, 64)) return null;
    tlsPeerKeySha256 = rec.tlsPeerKeySha256;
  }
  if (rec.pcr0 !== undefined) {
    if (!isNonZeroHex(rec.pcr0, 96, true)) return null;
    pcr0 = rec.pcr0.toLowerCase();
  }
  if (rec.pcr3 !== undefined) {
    if (!isNonZeroHex(rec.pcr3, 96, true)) return null;
    pcr3 = rec.pcr3.toLowerCase();
  }
  if (rec.releaseDigest !== undefined) {
    if (!isNonZeroHex(rec.releaseDigest, 64)) return null;
    releaseDigest = rec.releaseDigest;
  }
  if (rec.configRepo !== undefined) {
    if (typeof rec.configRepo !== "string") return null;
    const parts = rec.configRepo.split("/");
    if (
      parts.length !== 2 ||
      !/^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$/.test(parts[0]) ||
      !/^[a-zA-Z0-9_.-]{1,100}$/.test(parts[1]) ||
      parts[0] === "." ||
      parts[0] === ".." ||
      parts[1] === "." ||
      parts[1] === ".."
    ) {
      return null;
    }
    configRepo = rec.configRepo;
  }
  if (rec.cpu !== undefined) {
    if (rec.cpu !== "sev-snp" && rec.cpu !== "tdx") return null;
    cpu = rec.cpu;
  }
  if (rec.measurement !== undefined) {
    if (!isNonZeroHex(rec.measurement, 96)) return null;
    measurement = rec.measurement;
  }
  if (rec.imageDigest !== undefined) {
    if (typeof rec.imageDigest !== "string" || !rec.imageDigest.startsWith("sha256:") ||
      !isNonZeroHex(rec.imageDigest.slice(7), 64)) {
      return null;
    }
    imageDigest = rec.imageDigest;
  }
  if (rec.manifestSha256 !== undefined) {
    if (!isNonZeroHex(rec.manifestSha256, 64)) return null;
    manifestSha256 = rec.manifestSha256;
  }
  if (rec.verifierEd25519 !== undefined) {
    if (!isNonZeroHex(rec.verifierEd25519, 64)) return null;
    verifierEd25519 = rec.verifierEd25519;
  }
  if (rec.quoteBase64 !== undefined) {
    if (typeof rec.quoteBase64 !== "string" || rec.quoteBase64.length === 0 ||
      rec.quoteBase64.length > 24576 || rec.quoteBase64.length % 4 !== 0 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(rec.quoteBase64)) {
      return null;
    }
    quoteBase64 = rec.quoteBase64;
  }

  return {
    evidenceHash: raw.evidenceHash,
    timestampMs: raw.timestampMs,
    ...(quoteSha256 !== undefined ? { quoteSha256 } : {}),
    ...(gpuEvidenceSha256 !== undefined ? { gpuEvidenceSha256 } : {}),
    ...(tlsPeerKeySha256 !== undefined ? { tlsPeerKeySha256 } : {}),
    ...(pcr0 !== undefined ? { pcr0 } : {}),
    ...(pcr3 !== undefined ? { pcr3 } : {}),
    ...(releaseDigest !== undefined ? { releaseDigest } : {}),
    ...(configRepo !== undefined ? { configRepo } : {}),
    ...(cpu !== undefined ? { cpu } : {}),
    ...(measurement !== undefined ? { measurement } : {}),
    ...(imageDigest !== undefined ? { imageDigest } : {}),
    ...(manifestSha256 !== undefined ? { manifestSha256 } : {}),
    ...(verifierEd25519 !== undefined ? { verifierEd25519 } : {}),
    ...(quoteBase64 !== undefined ? { quoteBase64 } : {}),
  };
}

function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(unavailable());
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(unavailable());
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

export function probeAttestedEndpoint(config: AttestedEndpoint): Promise<AttestationEvidence> {
  const program = Effect.gen(function* () {
    const endpoint = approvedOrigin(config);
    const useNative = config.helperPath === undefined && config.python === undefined;
    const native = useNative ? loadNativeTransport() : null;
    if (native) {
      return yield* Effect.tryPromise({
        try: async () => {
          const json = await raceWithAbort(
            native.probeAttestedEndpoint(nativeConfigJson(config, endpoint)),
            AbortSignal.timeout(TIME_LIMIT),
          );
          const parsed = validateEvidence(JSON.parse(json) as unknown);
          if (!parsed) throw unavailable();
          return parsed;
        },
        catch: () => unavailable(),
      });
    }

    const { child, exit } = startHelper(config, endpoint, AbortSignal.timeout(TIME_LIMIT), true);
    child.stdin.end();
    return yield* Effect.gen(function* () {
      const iterator = child.stdout[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
      const [raw] = yield* readHeader(iterator);
      const parsed = validateEvidence(raw);
      if ((yield* Effect.promise(() => exit)) !== 0 || !parsed) {
        return yield* Effect.fail(unavailable());
      }
      return parsed;
    }).pipe(Effect.catchCause(() => {
      child.kill();
      return Effect.fail(unavailable());
    }));
  });
  return Effect.runPromise(program);
}

export function createAttestedFetch(config: AttestedEndpoint, options?: AttestedFetchOptions): typeof fetch {
  const endpoint = approvedOrigin(config);
  const useNative = config.helperPath === undefined && config.python === undefined;
  return (input, init) => Effect.runPromise(Effect.gen(function* () {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.origin !== endpoint.origin || !FORWARDED_METHODS.has(request.method)) {
      return yield* Effect.fail(new TypeError("Request is outside the approved attested endpoint"));
    }

    const body = yield* readRequestBody(request);
    const headers = Array.from(request.headers).filter(([name]) => !EXCLUDED_HEADERS.has(name));
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(TIME_LIMIT)]);
    signal.throwIfAborted();

    const native = useNative ? loadNativeTransport() : null;
    if (native) {
      return yield* Effect.tryPromise({
        try: async () => {
          const result = await raceWithAbort(
            native.attestedHttpRequest(
              nativeConfigJson(config, endpoint),
              request.method,
              url.pathname + url.search,
              JSON.stringify(headers),
              body,
            ),
            signal,
          );
          const rawHeaders: unknown = JSON.parse(result.headersJson);
          const { status, headers: responseHeaders } = await Effect.runPromise(
            responseMetadata({ status: result.status, headers: rawHeaders }),
          );
          let evidence: AttestationEvidence | undefined;
          if (result.evidenceJson !== undefined) {
            const parsed = validateEvidence(JSON.parse(result.evidenceJson) as unknown);
            if (!parsed) throw unavailable();
            evidence = parsed;
          }
          if (status === 204 || status === 205 || request.method === "HEAD") {
            if (result.body.length) throw unavailable();
            if (evidence !== undefined) options?.onAttestation?.(evidence);
            return new Response(null, { status, headers: responseHeaders });
          }
          if (result.body.length > RESPONSE_LIMIT) throw unavailable();
          if (evidence !== undefined) options?.onAttestation?.(evidence);
          return new Response(new Uint8Array(result.body), { status, headers: responseHeaders });
        },
        catch: () => unavailable(),
      });
    }

    const { child, exit } = startHelper(config, endpoint, signal, false);
    const iterator = child.stdout[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
    child.stdin.end(JSON.stringify({ method: request.method, path: url.pathname + url.search, headers,
      body: body.toString("base64") }));
    return yield* Effect.gen(function* () {
      const [raw, firstBody] = yield* readHeader(iterator);
      const { status, headers: responseHeaders, evidence } = yield* responseMetadata(raw);
      if (status === 204 || status === 205 || request.method === "HEAD") {
        if (firstBody.length || (yield* Effect.promise(() => exit)) !== 0) {
          return yield* Effect.fail(unavailable());
        }
        if (evidence !== undefined) options?.onAttestation?.(evidence);
        return new Response(null, { status, headers: responseHeaders });
      }

      if (evidence !== undefined) options?.onAttestation?.(evidence);
      let pending: Buffer | undefined = firstBody.length ? firstBody : undefined;
      let responseSize = 0;
      const stream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          try {
            const next = pending === undefined ? await iterator.next() : { done: false, value: pending };
            pending = undefined;
            if (next.done) {
              if (await exit !== 0) throw unavailable();
              controller.close();
              return;
            }
            responseSize += next.value.length;
            if (responseSize > RESPONSE_LIMIT) throw unavailable();
            controller.enqueue(next.value);
          } catch {
            child.kill();
            controller.error(unavailable());
          }
        },
        cancel() { child.kill(); },
      });
      return new Response(stream, { status, headers: responseHeaders });
    }).pipe(Effect.catchCause(() => {
      child.kill();
      return Effect.fail(unavailable());
    }));
  }));
}
