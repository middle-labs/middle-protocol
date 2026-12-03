import { readFile } from "node:fs/promises";
import { decodeManifest } from "@untethered-router/protocol";
import { Effect } from "effect";

export function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name}`);
  return value;
}

export function readManifest() {
  return Effect.gen(function* () {
    const inline = process.env.ROUTER_MANIFEST_JSON;
    if (inline !== undefined && process.env.ROUTER_MANIFEST !== undefined) {
      return yield* Effect.fail(new Error("Set one manifest source"));
    }
    const text = inline ?? (yield* Effect.promise(() => readFile(env("ROUTER_MANIFEST"), "utf8")));
    return decodeManifest(JSON.parse(text));
  });
}

export function port(name: string, fallback: number): number {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value < 1 || value > 65535) throw new Error(`Invalid ${name}`);
  return value;
}
