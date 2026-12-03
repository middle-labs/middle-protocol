# Marketplace verification

`src/lib.rs` holds the program ID and Anchor entrypoints. Each file under `src/instructions/` keeps a group of handlers with its Anchor account contexts. Account layouts, errors, and events live in their own files. The layout follows the [Anchor v2 multi-file template](https://github.com/otter-sec/anchor/blob/v2.0.0-rc.4/cli/src/template.rs#L143-L225) and the [Blueshift escrow example](https://learn.blueshift.gg/en/challenges/anchor-escrow#template).

## Formal verification targets

The pure Rust modules, and the counter methods in `src/state.rs`, use integers and byte arrays. They can be checked with symbolic inputs without bringing Anchor, a validator, or Solana objects into the proof.

| Module | Property to prove | Assumptions |
| --- | --- | --- |
| [Settlement arithmetic](src/rules.rs) | An allowed voucher yields a payout and fee that sum to the increase in the cumulative amount. The fee is the difference of the rounded cumulative fees. Splitting a settlement preserves both final totals, including at integer limits. | `settled < cumulative <= deposit` and `fee_bps <= MAX_FEE_BPS`. Check the invalid-input path separately. |
| [Deadline and role rules](src/rules.rs) | A deadline is accepted exactly when its duration is positive and within the limit. A pending fee activates at the scheduled time, with zero reserved for no schedule. The guardian can impose a restriction. Only the admin can lift one. The guardian is whoever `Config.guardian` names now, so a rotated-out guardian holds neither power. A current attestation must match the verifier epoch and have time remaining. | The handlers supply the chain clock, signer address, and validated account state. |
| [Grant currency and slots](src/rules.rs) | A grant is current exactly when a curator is appointed, the slot is not empty, the grant carries the live curator epoch, and the time is before its expiry. A slot is free exactly when it is empty or carries another epoch, so a lapsed grant of the live epoch keeps its slot until it is cleared or overwritten. | The handlers supply the chain clock and the epoch from `Config`. |
| [Curator roles](src/rules.rs) | A curator is cleared or differs from the admin, guardian and verifier. The admin may appoint, clear and void earlier grants. The guardian may only clear, and never void. `is_valid_guardian` and `is_valid_admin` accept a key only when it is non-zero and differs from the other three roles, so no rotation can collapse two roles into one key. | The checks run against the live roles whenever a role is set: when a curator is appointed, and in `set_verifier`, `set_guardian` and `propose_admin`. `initialize` applies `is_valid_guardian` and `is_valid_verifier` with no curator. `accept_admin` checks `is_valid_admin` again, because another role may have rotated since the proposal. |
| [Text grammars](src/rules.rs) | A label name is 2 to 16 bytes of `a-z0-9` then zero padding. Other text is printable ASCII then zero padding. A jurisdiction is two capitals or two zero bytes. A website is empty or starts with `https://`. Padding is canonical, so one byte string stands for one name. | The array length bounds each field. |
| [Provider counters](src/state.rs) | `record_settlement` and `record_ban` return nothing, use saturating additions only, never lower a field, count only channels whose fee snapshot is above zero, and write `first_fee_at` once. | `settle` calls `record_settlement` after `settlement_amounts` has succeeded. `set_provider_banned` calls `record_ban` only on a not-banned to banned transition. |
| [Voucher encoding and layout](src/voucher_format.rs) | Encoding commits to the program, the channel address, the buyer-chosen `channel_id`, and the cumulative amount at fixed offsets. A channel address is derived from the buyer and a sequence number that only increases, so on one cluster a channel address is never reused. The layout predicate requires the exact single-signature header, buyer key, and message. Any byte-slice length can be checked safely. | The Solana runtime verifies the 64 signature bytes. The message carries no cluster binding. A deployment of the same program ID on two clusters relies on clients choosing a fresh random `channel_id` per channel, as the CLI does. |

[Kani proof harnesses](src/kani_proofs.rs) (`#[cfg(kani)]`) formally verify all seven target groups above plus unbounded inductive governance and escrow-conservation invariants using symbolic inputs (`kani::any`) under Kani (`kani-verifier 0.68.0`, CBMC `6.11.0`):

```sh
# One-time setup:
# cargo install --locked kani-verifier && cargo kani setup
just verify-formal
# or directly:
cargo kani -p inference-marketplace --output-format terse -j 4
```

### Verified Kani proof harnesses (37 total: 31 on-chain + 6 off-chain protocol)

1. **Settlement arithmetic (`src/rules.rs`)**
   - `proof_settlement_zero_fee_full_u64` — Direct bit-precise verification of `settlement_amounts` over full `u64` (`0..=u64::MAX`) at `fee_bps == 0`.
   - `proof_settlement_u64_max_boundary_no_overflow` — Direct bit-precise verification of `settlement_amounts(0, u64::MAX, fee_bps)` over all `fee_bps <= MAX_FEE_BPS` (no `u128` multiply or `u64::try_from` overflow) and safe `None` rejection for `fee_bps > 10_000`.
   - `proof_settlement_unit_step_and_period_contract` — Direct bit-precise verification of `settlement_amounts(r, r + 1, fee_bps)` across an entire `10_000`-unit rounding period (`r in 0..10_000`) for representative and extremal rates (`0, 1, 250, 999, 1_000` bps), complemented by `rules::tests::exhaustive_unit_step_contract_discharges_full_rounding_period` which exhaustively checks all `10_000 × 1_001 = 10,010,000` `(r, fee_bps)` pairs to discharge the monotone 1-Lipschitz unit-step contract over `u64 × [0..=MAX_FEE_BPS]`.
   - `proof_settlement_conservation_and_telescoping_full_u64` — Compositional full-`u64` proof (`0 <= s0 < s1 < s2 <= u64::MAX`, all `fee_bps <= MAX_FEE_BPS`) of per-step conservation (`provider + fee == delta`) and split invariance / telescoping (`fee(s0→s1) + fee(s1→s2) == fee(s0→s2)` and `provider(s0→s1) + provider(s1→s2) == provider(s0→s2)`).
   - `proof_settlement_rejects_invalid_cumulative_inputs` — Full-`u64` rejection of non-increasing (`cumulative <= settled`) and over-deposit (`cumulative > deposit`) inputs, and `settlement_amounts` returning `None` when `cumulative < settled`.
2. **Deadlines, fee timelock, buyer sequence, attestations & restrictions (`src/rules.rs`, `src/state.rs`)**
   - `proof_deadline_exact_spec_and_no_overflow` — Exact `i128` specification of `is_valid_deadline` over full `i64 × i64 × i64` with no signed overflow.
   - `proof_fee_timelock_activation` — Exact specification of `rules::fee_at` and `Config::fee_at` over full `i64 × u16 × u16 × i64` including `activates_at == 0`.
   - `proof_buyer_sequence_strictly_monotonic_no_reuse` — `BuyerSequence::next` strictly increases via `checked_add(1)` and rejects wrap-around at `u64::MAX`, preventing channel PDA reuse on a cluster.
   - `proof_restriction_authority_matrix` — Full 32-byte symbolic authority proof for `can_set_restriction`.
   - `proof_attestation_epoch_expiry_and_revocation` — Exact epoch + expiry predicate, immediate invalidation on verifier epoch increment, and `Provider::revoke_attestation` clearing state.
3. **Role separation & inductive governance non-collapse (`src/rules.rs`)**
   - `proof_role_validators_prevent_zero_and_collapse` — Full 32-byte symbolic proof of `is_valid_{admin,guardian,verifier,curator}`.
   - `proof_curator_authority_matrix` — Admin appoints/clears/voids; guardian clears only and never voids; strangers rejected.
   - `proof_governance_role_separation_inductive_invariant` — Base case (`initialize`) + inductive step over all 5 governance role transitions (`set_verifier`, `set_guardian`, `set_curator`, `propose_admin`, `accept_admin`) proving pairwise role disjointness can never collapse across any unbounded sequence of rotations.
4. **Grant currency & `ProviderTrust` slot uniqueness (`src/rules.rs`, `src/state.rs`)**
   - `proof_grant_currency_and_slot_freedom_spec` — Exact specs for `is_current_grant` and `is_free_slot`, mutual exclusion of current and free slots, and epoch-void invalidation.
   - `proof_provider_trust_slot_uniqueness_and_clear` — Inductive proof over all `MAX_GRANTS = 8` symbolic slots that `slot_holding` / `slot_for_grant` preserve label uniqueness and cleanly reclaim cleared slots.
5. **Canonical text grammars (`src/rules.rs`)**
   - `proof_label_name_grammar_and_canonical_padding` — Full 16-byte symbolic proof of `is_label_name`.
   - `proof_meaning_and_text_grammar_canonical` — Symbolic 24-byte proof of length-polymorphic `is_text` and `is_meaning` with canonical NUL padding (covers empty, 1-byte, full without NUL, every NUL split position, trailing garbage after NUL, and all non-printable bytes).
   - `proof_jurisdiction_and_website_grammar` — Full 2-byte symbolic `is_jurisdiction` and 16-byte symbolic `is_website` (`empty` or `https://` + printable ASCII + canonical NUL padding).
6. **Provider counters (`src/state.rs`)**
   - `proof_provider_stats_settlement_invariants` — Full symbolic proof of `ProviderStats::record_settlement`: zero-fee no-op, saturating monotonicity, write-once `first_fee_at` on `fee > 0`, and non-interference with ban counters.
   - `proof_provider_stats_ban_invariants` — Full symbolic proof of `ProviderStats::record_ban`: saturating `ban_count`, `last_ban_at` update, and non-interference with fee counters.
7. **Voucher encoding & Ed25519 proof layout (`src/voucher_format.rs`)**
   - `proof_voucher_encoding_injective_and_fixed_offsets` — Full symbolic proof of fixed field offsets, little-endian amount, and bijective commitment (`encode(t1) == encode(t2) <=> t1 == t2`).
   - `proof_matches_proof_safe_and_exact_binding` — Safe rejection of any slice length `!= 236` (`0..=240`) and exact iff binding on the 16-byte header, 32-byte buyer key, and 124-byte message for arbitrary 236-byte buffers.
8. **Stateful escrow fund conservation (`src/rules.rs`)**
   - `proof_channel_escrow_conservation_inductive` — Unbounded inductive proof over full `u64` (`deposit + dust <= u64::MAX`) covering `open_channel` (base case), arbitrary `N >= 0` sequential `settle` transitions (inductive step), and terminal `reclaim`: proves `settled <= deposit`, `vault + settled == deposit + dust`, `provider_received + fee_vault_received == settled`, no vault underflow on settle, and global conservation `provider_received + fee_vault_received + buyer_reclaimed == deposit + dust` upon reclaim.
9. **Governance timelocks, expiry & automatic circuit breakers (`src/rules.rs`)**
   - `proof_fee_schedule_increases_delayed_and_decreases_immediate` — Full `i64 × u16` proof that fee increases wait `24h` (`FEE_DELAY_SECONDS`) with non-zero activation timestamp while decreases/cancellations apply immediately.
   - `proof_admin_handover_timelock_and_expiry` — Full `i64` proof of `48h` activation delay + `7d` acceptance window, exact boundary classification (`Unauthorized`, `TimelockActive`, `Authorized`, `Expired`), and signed overflow rejection.
   - `proof_treasury_timelock_activation` — Full `i64` proof of `24h` treasury rotation delay (`NoPending`, `TimelockActive`, `Ready`) and signed overflow rejection.
   - `proof_circuit_breaker_authority_and_inflow_bounds` — Full symbolic proof of `is_valid_circuit_breaker`, `can_set_circuit_breaker` (admin unrestricted; guardian strictly tighten-only, never loosening or disabling active caps), and `check_and_record_inflow` (never exceeds per-channel or rolling window caps and never overflows `u64`).
   - `proof_circuit_breaker_rolling_window_inductive_conservation` — Multi-open inductive proof over arbitrary sequential deposits in the same window and across window rollovers (`t0 > 0 && t1 >= t0`), proving cumulative inflow stays bounded by `window_inflow_cap` and resets cleanly on rollover.
10. **Helius Rings atomic lifecycle, reclaim gating & channel term isolation (`src/rules.rs`)**
    - `proof_rings_settle_reclaim_exact_payout_and_refund_conservation` — Compositional full-`u64` proof of `open-rings` → partial `settle-rings` → final `settle-rings` → `reclaim-rings`: proves net provider payout + fee vault + shielded refund == deposit with zero rounding leak.
    - `proof_reclaim_eligibility_and_dust_sweep_conservation` — Exact specification proof of production `can_reclaim_channel(settled, deposit, now, expires_at)` plus dust-sweep fund conservation (`provider + fee + vault_balance == deposit + dust`).
    - `proof_channel_terms_isolated_from_governance_rotations` — Proves that scheduling and activating a new global `Config` fee never alters an already-open channel's snapshotted `fee_bps` or settlement conservation.
11. **Off-chain Rust protocol crate (`crates/untethered-protocol/src/kani_proofs.rs`, 6 harnesses)**
    - `proof_judge_increment_exact_spec_and_no_overflow` — Full-`u64` iff specification proof of `judge_increment` (exact bounds, no wraparound, and `recorded` hint emitted strictly on journal-position mismatch).
    - `proof_two_phase_metered_billing_conservation_and_cap` — Full-`u64` proof of 2-phase REST metering (`start` min-charge voucher + `release` remainder voucher): enforces spend cap, deposit bound, exact cumulative sum, and replay rejection at both phases.
    - `proof_voucher_encoding_matches_anchor_and_injective` — Exact 124-byte `INFERENCE_CHANNEL_V1` layout and bijective injectivity matching `programs/inference_marketplace`.
    - `proof_price_usage_exact_ceiling_and_overflow_safety` — Exact mathematical ceiling specification `(charge - 1) * 1_000_000 < numerator <= charge * 1_000_000` across all four disjoint token buckets.
    - `proof_price_usage_rejects_unsafe_counts_and_u64_overflow` — Symbolic rejection of any 4-bucket sum above `MAX_SAFE_INTEGER` and any weighted numerator exceeding `u64::MAX * 1_000_000`.
    - `proof_charge_for_floor_dominance_and_positivity` — Proves `charge_for_units >= max(1, minimum_charge, price_usage)`, zero-usage floor behavior, and error propagation on invalid usage.

## Runtime checks

The Anchor handlers and [voucher adapter](src/voucher.rs) own account validation, the instruction sysvar, and SPL Token calls. Privileged global-config and curator instructions additionally enforce two runtime multisig guards (SDLC §3.2.1):
- `require_cpi_invocation` checks `SysvarInstructions` (`get_instruction_relative(0)`) and rejects any direct top-level call (`MarketplaceError::CpiRequired`), requiring CPI execution from an on-chain multisig or governance program (e.g., Squads v4).
- `require_off_curve` checks `!address.is_on_curve()` (`MarketplaceError::MultisigRequired`) on `admin`, `guardian`, and non-zero `curator` in `initialize`, `set_guardian`, `set_curator`, `propose_admin`, and `accept_admin`, preventing any EOA keypair from holding those roles. `initialize` is top-level callable by the deployment's `upgrade_authority` and assigns `Config.admin` directly to the off-curve Admin multisig PDA.
- `GovernanceQueue` (`seeds = [b"governance"]`) isolates timelocked admin and treasury proposals from `Config`, keeping `SetProviderInfo` and `SetLabel` safely inside the 4 KB SBF stack frame while reserving 64 bytes for future governance fields.
- `DefineLabel`, `SetLabel`, and `SetProviderInfo` decouple `payer: Signer` from `admin` / `curator`, so 0-lamport Squads Vault PDAs can execute without holding SOL for account rent.
- `tests/upgrade.rs` verifies bit-for-bit Borsh layout parity across all seven on-chain account types with `crates/untethered-protocol` and simulates an in-place BPF Loader v3 upgrade preserving open channels, fees, and pending proposals. Voucher verification depends on the immediately preceding Ed25519 instruction succeeding on Solana. A handler-level proof of the full escrow transition also needs a model of token transfers, account closure, and transaction rollback. [Certora Solana methodology](https://docs.certora.com/en/latest/docs/solana/methodology.html)

Settlement never reads the treasury, so a closed, reassigned or frozen treasury token account cannot block a provider payout. `settle` pays the provider from the channel vault and moves any fee into `fee_vault`, a program-owned token account at `[b"fees", mint]` whose authority is the `config` PDA. `Channel` keeps no treasury field, and a fee of zero moves nothing into it. `withdraw_fees` needs no signer besides the fee payer. It checks `treasury_tokens` against the canonical associated token account of the live `config.treasury`, sweeps the whole fee vault with `transfer_checked` signed by the `config` PDA, returns without a transfer when the vault is empty, and works while the market is paused. `set_treasury` only changes where the next withdrawal goes. The admin role moves in two steps: `propose_admin` names a successor (the zero address cancels), and `accept_admin` must be signed by that key. The BPF loader's upgrade authority is a separate key held by the loader and does not follow `accept_admin`. Move it with the loader's own set-authority command if it should follow the admin.

Labels and statistics add four runtime properties that the integration tests check and the pure rules cannot. `require_label` is read-only and takes no signer, so it binds only in a transaction the buyer builds: a buyer that leaves it out is not protected by it. Every account of the curator instructions is a seed-checked PDA, a signer pinned to `config`, or `system_program`, and none takes a token account, a mint, a channel or a vault. `provider_stats` is derived from the channel's provider in `settle` and from the provider record in `set_provider_banned`, so any caller can supply the right one and a wrong one fails the transaction before any state changes. The statistics account is program-owned and never closed.

`settle` and `set_provider_banned` assume a fresh deployment: every provider is registered by this version, so every provider has a statistics account. An in-place upgrade with existing providers would need a migration instruction that creates the missing accounts, because a provider without one could not be settled against or banned. `Config` also gained four trailing fields (`curator`, `curator_epoch`, `label_count`, `pending_admin`), and an existing `Config` account is too short to decode as the new layout, so every instruction that loads it (`open_channel`, `attest_provider`, `set_provider_banned`, the governance and label instructions) would fail until a migration reallocates it. `Channel` lost its `treasury` field, so an open channel from an earlier version no longer decodes, and `initialize` now creates the fee vault. Deploy this version to a fresh program address, or add the migrations before upgrading in place.

The SBF build exits 0 even when it reports a stack-frame overflow, so read its output (`grep -i stack`). A first design that kept the whole label vocabulary in one 1.3 KB account beside the trust record overflowed the 4 KB frame in `define_label` and `set_label`, and both failed at run time with an access violation. Each label is now its own 81-byte account and `Config` counts them, so the largest context is `Config`, `Provider` and `ProviderTrust` (about 1.4 KB) and the build reports no stack problem. Every handler runs in the integration tests, which would show an overflow as a failed transaction.

Measured compute units (LiteSVM, one `settle` transaction, 16 fixed key sets, because a PDA derivation costs more for some keys): `settle` took 22,537 to 32,709 units (mean 25,521) before and 23,285 to 33,447 (mean 26,503) after, a rise of 738 to 1,712. Two `require_label` guards in their own transaction took 4,750 to 8,646 units (mean 6,178). `open_channel` is unchanged. After the fee vault replaced the treasury token account in `settle`, the same measurement gave 22,026 to 34,186 units (mean 24,149). Re-measure with `MARKETPLACE_BEFORE_SO=<old program.so> cargo +1.98.1 test -p inference-marketplace --test stats compute_units -- --nocapture`.

Rebuild the SBF before running LiteSVM so the integration tests load the current program. Generate the IDL with a host Rust toolchain new enough for the locked LiteSVM dependencies. Use the generated IDL to compare instruction signatures, account layout and order, PDA seeds, events, and errors across refactors.

```sh
NO_DNA=1 anchor build --ignore-keys --no-idl
PATH="$(dirname "$(rustup which --toolchain 1.98.1 cargo)"):$PATH" \
  NO_DNA=1 anchor idl build -p inference_marketplace -o target/idl/inference_marketplace.json -- --locked --offline
cargo +1.98.1 test --locked --offline -p inference-marketplace
npm run test:legacy
```
