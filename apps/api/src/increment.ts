export interface IncrementClaim {
  /** intent.baseline: the journal position when the buyer opened the request. */
  baseline: bigint;
  /** intent.maxCharge: the cap for the whole request, across both vouchers. */
  maxCharge: bigint;
  /** What this voucher adds: the minimum charge, then the charge minus the minimum. */
  amount: bigint;
  /** voucher.cumulativeUnits. */
  cumulative: bigint;
  /** max(journal, on-chain settled), read just now. */
  paid: bigint;
  deposit: bigint;
}

/** `recorded` is set exactly when the journal is not where the intent says. */
export type IncrementVerdict = { readonly ok: true } | { readonly ok: false; readonly recorded?: bigint };

/** Money rules for one voucher. `store.accept` still enforces the exact increment atomically at the write. */
export function judgeIncrement(claim: IncrementClaim): IncrementVerdict {
  const { baseline, maxCharge, amount, cumulative, paid, deposit } = claim;
  if (amount <= 0n || baseline + maxCharge > deposit) return { ok: false };
  if (cumulative <= baseline || cumulative > baseline + maxCharge) return { ok: false };
  if (paid < baseline || cumulative !== paid + amount) return { ok: false, recorded: paid };
  return { ok: true };
}
