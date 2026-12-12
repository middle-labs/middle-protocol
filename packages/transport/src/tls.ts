import { X509Certificate, createHash } from "node:crypto";
import { request as httpsRequest } from "node:https";
import { Readable } from "node:stream";
import { checkServerIdentity } from "node:tls";
import { Effect } from "effect";

export function requiredPolicy(name: "ROUTER_TLS_REQUIRE_PQ" | "ROUTER_REQUIRE_PQ_VOUCHERS"): boolean {
  const value = process.env[name]?.trim().toLowerCase();
  if (!value || ["0", "no", "false"].includes(value)) return false;
  if (["1", "yes", "true"].includes(value)) return true;
  throw new Error("Invalid " + name);
}

export function routerTlsOptions() {
  const groups = "SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024";
  return {
    minVersion: "TLSv1.3" as const,
    maxVersion: "TLSv1.3" as const,
    ecdhCurve: requiredPolicy("ROUTER_TLS_REQUIRE_PQ") ? groups : groups + ":P-384",
    ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
  };
}

export const routerFetch: typeof fetch = async (input, init) => {
  if (!requiredPolicy("ROUTER_TLS_REQUIRE_PQ")) return globalThis.fetch(input, { ...init, redirect: "error" });
  const request = new Request(input, init);
  const url = new URL(request.url);
  if (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
    return globalThis.fetch(request, { redirect: "error" });
  }
  if (url.protocol !== "https:") throw new Error("Strict transport requires HTTPS");
  return send(request);
};

export function sendPinned(request: Request, publicKey: string): Promise<Response> {
  if (!publicKey) throw new Error("Missing TLS key pin");
  return send(request, publicKey);
}

function send(request: Request, publicKey?: string): Promise<Response> {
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
        ...routerTlsOptions(),
        rejectUnauthorized: true,
        checkServerIdentity(host, certificate) {
          const identityError = checkServerIdentity(host, certificate);
          if (identityError || publicKey === undefined) return identityError;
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
      return yield* Effect.fail(new Error("Unexpected response from router endpoint"));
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
