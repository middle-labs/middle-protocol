import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { Effect } from "effect";
import type { LocalModel } from "./service.js";
import type { InferenceRequest, InferenceResult } from "./wire.js";

const MAX_OUTPUT = 8 * 1024 * 1024;

export function createProcessModel(executable: string): LocalModel {
  if (!isAbsolute(executable)) throw new Error("Model executable must use an absolute path");
  function execute<T>(operation: "infer" | "count", request: InferenceRequest, signal: AbortSignal): Effect.Effect<T, Error> {
    return Effect.callback<T, Error>((resume) => {
      const records: Buffer[] = [];
      let size = 0;
      const child = spawn(executable, [], {
        env: { PATH: "/usr/local/bin:/usr/bin:/bin", LANG: "C.UTF-8" },
        stdio: ["pipe", "pipe", "ignore"], signal, killSignal: "SIGKILL", detached: true,
      });
      const stopGroup = () => {
        if (child.pid === undefined) return;
        try { process.kill(-child.pid, "SIGKILL"); } catch {}
      };
      signal.addEventListener("abort", stopGroup, { once: true });
      child.once("exit", stopGroup);
      child.once("error", () => resume(Effect.fail(new Error("Model process could not run"))));
      child.stdin.on("error", () => {});
      child.stdout.on("data", (chunk: Buffer) => {
        size += chunk.byteLength;
        if (size > MAX_OUTPUT) {
          stopGroup();
          return;
        }
        records.push(chunk);
      });
      child.once("close", (status) => {
        signal.removeEventListener("abort", stopGroup);
        if (status !== 0 || size > MAX_OUTPUT) {
          resume(Effect.fail(new Error("Model process failed")));
          return;
        }
        try { resume(Effect.succeed(JSON.parse(Buffer.concat(records).toString("utf8")) as T)); }
        catch { resume(Effect.fail(new Error("Model returned invalid JSON"))); }
      });
      if (signal.aborted) stopGroup();
      child.stdin.end(JSON.stringify({ operation, request }));
    });
  }
  return {
    infer: (request, signal) => execute<InferenceResult>("infer", request, signal),
    count: (request, signal) => execute<number>("count", request, signal),
  };
}
