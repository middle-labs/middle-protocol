import assert from "node:assert/strict";
import { test } from "node:test";
import { createRequire } from "node:module";
import { generateKeyPairSync, sign } from "node:crypto";

test("Rings uses native DCAP verification and fails closed without browser crypto", () => {
  const sdk = import.meta.resolve("@heliuslabs/spr");
  const path = createRequire(sdk).resolve("@phala/dcap-qvl");
  const load = createRequire(path);
  const quote = load(path);
  assert.equal(quote.isBrowser, false);
  assert.throws(() => quote.verify(new Uint8Array(), {}, 0));
  assert.throws(() => new (load("elliptic").ec)("p256"), /disabled/);
  const native = load("./crypto-compat");
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const signature = sign("sha256", Buffer.from("fixture"), privateKey);
  const verify = (text) =>
    native.createVerify("sha256").update(text).verify(publicKey, signature);
  assert.equal(verify("fixture"), true);
  assert.equal(verify("modified"), false);
});
