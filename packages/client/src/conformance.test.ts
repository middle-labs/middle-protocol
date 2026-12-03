import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { intentBytes, type SpendIntent } from "./index.js";

test("spend intent canonical encoding matches shared conformance vectors", () => {
  const fixturePath = new URL("../../../fixtures/protocol-conformance.json", import.meta.url);
  const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as {
    spendIntents: Array<{
      name: string;
      intent: SpendIntent;
      expectedCanonicalJson: string;
      expectedSha256Hex: string;
    }>;
  };

  assert.ok(fixture.spendIntents.length > 0);
  for (const entry of fixture.spendIntents) {
    const bytes = Buffer.from(intentBytes(entry.intent));
    assert.equal(bytes.toString("utf8"), entry.expectedCanonicalJson, entry.name);
    assert.equal(createHash("sha256").update(bytes).digest("hex"), entry.expectedSha256Hex, entry.name);
  }
});
