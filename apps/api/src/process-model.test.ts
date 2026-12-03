import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Effect } from "effect";
import { createProcessModel } from "./process-model.js";

test("one-process model runs with a bounded response and receives no payment secret", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "untethered-model-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const exe = join(dir, "model");
  await writeFile(exe, `#!${process.execPath}
let input = "";
process.stdin.on("data", (data) => { input += data });
process.stdin.on("end", () => {
  if (process.env.ROUTER_PAYMENT_TOKEN) process.exit(9);
  const { operation, request } = JSON.parse(input);
  if (operation === "count") process.stdout.write("12");
  else if (request.model === "fixture") process.stdout.write(JSON.stringify({
    content: [{ type: "text", text: "ok" }],
    usage: { input: 12, output: 1, cacheRead: 0, cacheWrite: 0 },
    stopReason: "end_turn"
  }));
});
`, { mode: 0o700 });
  const previous = process.env.ROUTER_PAYMENT_TOKEN;
  process.env.ROUTER_PAYMENT_TOKEN = "test-secret";
  t.after(() => {
    if (previous === undefined) delete process.env.ROUTER_PAYMENT_TOKEN;
    else process.env.ROUTER_PAYMENT_TOKEN = previous;
  });
  const model = createProcessModel(exe);
  const request = { model: "fixture", messages: [], tools: [], maxOutputTokens: 10, stream: false };
  assert.equal(await Effect.runPromise(model.count(request, AbortSignal.timeout(3000))), 12);
  assert.deepEqual((await Effect.runPromise(model.infer(request, AbortSignal.timeout(3000)))).content, [{ type: "text", text: "ok" }]);
});
