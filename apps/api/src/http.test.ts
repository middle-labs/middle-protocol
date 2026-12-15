import assert from "node:assert/strict";
import { once } from "node:events";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { Effect } from "effect";
import { createHttpService } from "./http.js";

async function startServer(
  options?: Parameters<typeof createHttpService>[2],
) {
  const server = createHttpService(
    (req) => Effect.promise(async () => {
      const body = req.method === "GET" || req.method === "HEAD" ? "" : await req.text();
      return Response.json({ method: req.method, length: body.length });
    }),
    undefined,
    options,
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  return { server, port };
}

function rawRequest(
  port: number,
  method: string,
  path: string,
  body?: string,
  chunked = false,
) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const headers: Record<string, string> = body
      ? chunked
        ? { "transfer-encoding": "chunked" }
        : { "content-length": String(Buffer.byteLength(body)) }
      : {};
    const req = httpRequest(
      { host: "127.0.0.1", port, method, path, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      },
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("createHttpService applies default and custom body caps and request timeouts", async (t) => {
  const defaultSrv = await startServer();
  t.after(() => defaultSrv.server.close());
  assert.equal(defaultSrv.server.requestTimeout, 45_000);

  const okGet = await rawRequest(defaultSrv.port, "GET", "/v1/models");
  assert.equal(okGet.status, 200);
  assert.deepEqual(JSON.parse(okGet.body), { method: "GET", length: 0 });

  const getWithBody = await rawRequest(defaultSrv.port, "GET", "/v1/models", "x");
  assert.equal(getWithBody.status, 413);

  const getChunked = await rawRequest(defaultSrv.port, "GET", "/v1/models", "x", true);
  assert.equal(getChunked.status, 413);

  const paymentSrv = await startServer({ maxBodyBytes: 32 * 1024, requestTimeoutMs: 15_000 });
  t.after(() => paymentSrv.server.close());
  assert.equal(paymentSrv.server.requestTimeout, 15_000);

  const okSmall = await rawRequest(paymentSrv.port, "POST", "/commit", "a".repeat(32 * 1024));
  assert.equal(okSmall.status, 200);
  assert.deepEqual(JSON.parse(okSmall.body), { method: "POST", length: 32 * 1024 });

  const tooLarge = await rawRequest(paymentSrv.port, "POST", "/commit", "a".repeat(32 * 1024 + 1));
  assert.equal(tooLarge.status, 413);

  const tooLargeChunked = await rawRequest(paymentSrv.port, "POST", "/commit", "a".repeat(32 * 1024 + 1), true);
  assert.equal(tooLargeChunked.status, 413);
});
