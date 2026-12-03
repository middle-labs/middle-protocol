import assert from "node:assert/strict";
import { test } from "node:test";
import { judgeIncrement, type IncrementClaim } from "./increment.js";

// A request opens at journal position 100 with a cap of 20; the minimum charge is 5 and the charge is 12.
const open: IncrementClaim = { baseline: 100n, maxCharge: 20n, amount: 5n, cumulative: 105n, paid: 100n, deposit: 1_000n };
const refused = { ok: false };

test("two exact increments of one request pass and nothing else does", () => {
  assert.deepEqual(judgeIncrement(open), { ok: true });
  assert.deepEqual(judgeIncrement({ ...open, amount: 7n, cumulative: 112n, paid: 105n }), { ok: true });
  assert.deepEqual(judgeIncrement({ ...open, amount: 4n }), { ok: false, recorded: 100n });
  assert.deepEqual(judgeIncrement({ ...open, cumulative: 106n }), { ok: false, recorded: 100n });
  assert.deepEqual(judgeIncrement({ ...open, amount: 0n, cumulative: 100n }), refused);
  assert.deepEqual(judgeIncrement({ ...open, amount: -5n }), refused);
});

test("the cap spans both vouchers", () => {
  const capped = { ...open, maxCharge: 10n, amount: 6n, cumulative: 106n };
  assert.deepEqual(judgeIncrement(capped), { ok: true });
  assert.deepEqual(judgeIncrement({ ...capped, cumulative: 112n, paid: 106n }), refused);
  assert.deepEqual(judgeIncrement({ ...capped, amount: 4n, cumulative: 110n, paid: 106n }), { ok: true });
  assert.deepEqual(judgeIncrement({ ...capped, amount: 1n, cumulative: 111n, paid: 110n }), refused);
});

test("an unfundable request is refused before any write", () => {
  assert.deepEqual(judgeIncrement({ ...open, deposit: 119n }), refused);
  assert.deepEqual(judgeIncrement({ ...open, deposit: 120n }), { ok: true });
  assert.deepEqual(judgeIncrement({ ...open, deposit: 119n, paid: 105n }), refused);
});

test("a hint appears only for a journal mismatch", () => {
  assert.deepEqual(judgeIncrement({ ...open, paid: 105n }), { ok: false, recorded: 105n });
  assert.deepEqual(judgeIncrement({ ...open, paid: 90n }), { ok: false, recorded: 90n });
  for (const claim of [
    { ...open, amount: 0n }, { ...open, deposit: 50n }, { ...open, maxCharge: 4n }, { ...open, cumulative: 100n },
  ]) {
    const verdict = judgeIncrement({ ...claim, paid: 105n });
    assert.deepEqual(verdict, refused);
    assert.equal(Object.hasOwn(verdict, "recorded"), false);
  }
});
