import { createServer as httpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as httpsServer, type ServerOptions } from "node:https";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { Effect } from "effect";

export type ObserveDelivery = (callback: (sent: boolean) => void) => void;
export type HttpHandler = (request: Request, observeDelivery: ObserveDelivery) => Effect.Effect<Response>;

const MAX_HTTP_BODY = 8 * 1024 * 1024 + 64 * 1024;

export function createHttpService(handler: HttpHandler, tls?: ServerOptions) {
  const listener = (request: IncomingMessage, response: ServerResponse) => {
    void Effect.runPromise(respond(request, response, handler));
  };
  const server = tls ? httpsServer(tls, listener) : httpServer(listener);
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.maxConnections = 128;
  return server;
}

function respond(incoming: IncomingMessage, outgoing: ServerResponse, handler: HttpHandler): Effect.Effect<void> {
  const abort = new AbortController();
  outgoing.on("close", () => abort.abort());
  let observer: ((sent: boolean) => void) | undefined;
  let sent = false;
  const program = Effect.gen(function* () {
    const parts: Buffer[] = [];
    let size = 0;
    const iterator = incoming[Symbol.asyncIterator]();
    for (;;) {
      const part = yield* Effect.promise(() => iterator.next());
      if (part.done) break;
      const chunk = part.value;
      size += chunk.length;
      if (size > MAX_HTTP_BODY) {
        outgoing.writeHead(413, { connection: "close", "cache-control": "no-store" }).end();
        yield* Effect.promise<unknown>(() => iterator.return?.() ?? Promise.resolve());
        return;
      }
      parts.push(chunk);
    }
    const path = incoming.url ?? "/";
    if (!path.startsWith("/") || path.startsWith("//")) {
      outgoing.writeHead(400, { "cache-control": "no-store" }).end();
      return;
    }
    const headers = new Headers();
    for (const [key, value] of Object.entries(incoming.headers)) {
      if (typeof value === "string") headers.set(key, value);
    }
    const method = incoming.method ?? "GET";
    const response = yield* handler(new Request(`http://router.invalid${path}`, {
      method, headers, body: method === "GET" || method === "HEAD" ? undefined : Uint8Array.from(Buffer.concat(parts)),
      signal: abort.signal,
    }), (callback) => { observer = callback; });
    outgoing.statusCode = response.status;
    response.headers.forEach((value, key) => outgoing.setHeader(key, value));
    outgoing.setHeader("cache-control", "no-store");
    const body = response.body;
    if (body) {
      yield* Effect.promise(() => pipeline(Readable.from(readBody(body), { signal: abort.signal }), outgoing));
    } else outgoing.end();
    sent = !abort.signal.aborted || outgoing.writableFinished;
  });
  return program.pipe(
    Effect.catchCause(() => Effect.sync(() => {
      if (!outgoing.headersSent) outgoing.writeHead(502, { "cache-control": "no-store" }).end("Request failed");
      else outgoing.destroy();
    })),
    Effect.ensuring(Effect.sync(() => observer?.(sent))),
  );
}

async function* readBody(body: ReadableStream<Uint8Array>) {
  const reader = body.getReader();
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) return;
      yield part.value;
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
