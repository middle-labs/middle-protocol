# Governance, Upgradability & Multisig Operations

This document specifies the production governance topology, deployment ceremony, upgrade procedure,
and incident-response playbooks for [`programs/inference_marketplace`](../programs/inference_marketplace/src/lib.rs),
aligned with `untethered-router/sdlc` (§3.2.1, §3.5, §5, §6, §8, §10, §12).

---

## 1. Tiered Custody Topology (Squads v4)

All privileged global-config and curator instructions enforce two on-chain invariants (SDLC §3.2.1):

1. **Off-curve PDA roles**: `Config.admin`, `Config.guardian`, and (when appointed) `Config.curator`
   must be off-curve PDAs (`!addr.is_on_curve()`), preventing any EOA keypair from holding them.
2. **CPI-only invocation**: Every privileged instruction inspects `SysvarInstructions` and rejects
   direct top-level calls (`MarketplaceError::CpiRequired`). Only `initialize` is top-level callable
   by the deployment's `upgrade_authority`, and it assigns `Config.admin` to the Admin Squads v4
   Vault PDA at genesis.

| Tier | Role | Custody (Squads v4) | Threshold (3–5 eng) | Squads Timelock | On-Chain Timelock | Key Policy (§6 / §12) |
| --- | --- | --- | --- | --- | --- | --- |
| **Tier 0** | `ProgramData` Upgrade Authority | Dedicated Upgrade Squads v4 Vault PDA | **3-of-5** (4-of-7 at scale, >=1 external signer) | **72h beta → 7d prod** (`= MAX_CHANNEL_SECONDS`), eventual `--final` | N/A (BPF Loader v3) | Dedicated hardware wallets only; never shared with `Config.admin` |
| **Tier 1** | `Config.admin` | Admin Squads v4 Vault PDA | **3-of-5** | `0s` (uses per-action on-chain timelocks) | **24h** fee hikes & treasury; **48h** admin handover (7d expiry) | Dedicated hardware wallets only |
| **Tier 1** | `Config.treasury` | Treasury Squads v4 Vault PDA | **3-of-5** (4-of-7 at scale) | **24h** | **24h** via `propose_treasury` → `apply_treasury` | Dedicated hardware wallets only; outbound USDC spends only (`withdraw_fees` is permissionless) |
| **Tier 2** | `Config.guardian` | Guardian Squads v4 Vault PDA | **2-of-3** (§5.2 minimum) | `0s` | None (restrict-only: pause, ban, clear curator, tighten circuit breaker) | Hardware / warm responder wallets; cannot unpause, unban, void grants, or loosen caps |
| **Tier 3** | `Config.curator` | Curator Squads v4 Vault PDA | **2-of-3** | `0s` | None (compliance labels up to 400d TTL) | Compliance signers; guardian can clear immediately |
| **Tier 3** | `Config.verifier` | AWS Nitro Enclave / KMS HSM signer | Automated (documented §3.2.1 exception) | N/A | Max 24h attestation TTL; instant epoch revocation via `set_verifier` | Never a raw keypair on disk; scoped solely to `attest_provider` |

- **Environment isolation (§12)**: The program keypair may be shared across devnet and mainnet for
  address continuity, but **all multisigs, signers, deployer keys, verifier keys, and treasury vaults
  must be strictly separate per environment**.
- **Deployer keypair (§3.5)**: Generated solely for deployment and **never** a multisig signer.
- **No upgrade bypass**: Rely on the 7-day mainnet upgrade timelock (`>= MAX_CHANNEL_SECONDS`) so
  every buyer and provider has a strict exit-before-upgrade window, combined with instant on-chain
  circuit breakers (`set_paused`, `set_provider_banned`, `set_circuit_breaker`).

---

## 2. Mainnet Genesis Ceremony (Strict 4-Step Order — SDLC §3.5)

### Pre-deploy gates
1. External security audit complete (or written team risk acceptance per §3.4.3) and all Critical/High findings resolved.
2. Devnet deployment soaked for **>= 14 days** (§3.5) with live monitoring active.
3. Reproducible build passes: `just build-verifiable` (zero SBF stack-frame warnings, recorded SHA-256).
4. `just build && just check && just test && just verify-formal` all pass on the tagged release commit.
5. Dedicated single-purpose deployer keypair funded with deployment SOL (never a multisig signer).

### Execution order
1. **Deploy binary** with the dedicated deployer keypair:
   ```sh
   solana program deploy target/deploy/inference_marketplace.so \
     --program-id <PROGRAM_KEYPAIR> --keypair <DEPLOYER_KEYPAIR> --url <MAINNET_RPC>
   ```
2. **Verify on-chain bytecode** (`solana-verify`) and submit the on-chain verify PDA
   (`verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`). **Redeploy on any mismatch.**
3. **Initialize, publish IDL & publish `program-metadata` (§10)**:
   - Run `initialize` signed by the deployer (`upgrade_authority`), assigning all production vaults at genesis:
     ```sh
     npm run market -- initialize \
       --admin "$ADMIN_SQUADS_VAULT" \
       --treasury "$TREASURY_SQUADS_VAULT" \
       --guardian "$GUARDIAN_SQUADS_VAULT" \
       --verifier "$MAINNET_VERIFIER_ADDRESS" \
       --fee-bps 250 \
       --wallet "$DEPLOYER_KEYPAIR" --send
     ```
   - Publish the Anchor IDL on-chain (`anchor idl init`).
   - Publish on-chain `program-metadata` containing security contact (`SECURITY.md`), disclosure URL, and source repository URL.
4. **Transfer upgrade authority to the Upgrade Squads v4 Vault**:
   ```sh
   solana program set-upgrade-authority 6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP \
     --new-upgrade-authority "$UPGRADE_SQUADS_VAULT" \
     --skip-new-upgrade-authority-signer-check \
     --keypair "$DEPLOYER_KEYPAIR" --url <MAINNET_RPC>
   ```
5. **Post-ceremony automated audit** (must exit 0):
   ```sh
   npm run market -- verify-governance \
     --expected-upgrade-authority "$UPGRADE_SQUADS_VAULT" \
     --expected-admin "$ADMIN_SQUADS_VAULT" \
     --expected-guardian "$GUARDIAN_SQUADS_VAULT" \
     --expected-treasury "$TREASURY_SQUADS_VAULT" \
     --expected-verifier "$MAINNET_VERIFIER_ADDRESS"
   ```
6. Log the deployment (operator, signed git tag / commit hash, `.so` SHA-256, timestamp, associated PR/issue).

---

## 3. Executing Multisig Governance Actions (No Local Private Keys)

Use `--authority <VAULT_PDA> --export-tx` to generate Squads v4 Transaction Builder payloads
without keeping any private keys on disk:

```sh
# Example: schedule a 24h treasury rotation from the Admin Squads Vault
npm run market -- propose-treasury \
  --treasury "$NEW_TREASURY_VAULT" \
  --authority "$ADMIN_SQUADS_VAULT" \
  --export-tx

# Example: configure the automatic open_channel circuit breaker (e.g. 500 USDC max/channel, 5000 USDC/hour)
npm run market -- set-circuit-breaker \
  --max-deposit 500000000 \
  --window-cap 5000000000 \
  --window-secs 3600 \
  --authority "$ADMIN_SQUADS_VAULT" \
  --export-tx

# Example: define a compliance label (decoupled executor pays rent; Vault PDA needs 0 SOL)
npm run market -- define-label \
  --name soc2 --meaning "SOC 2 Type II" \
  --authority "$ADMIN_SQUADS_VAULT" \
  --payer "$EXECUTOR_PUBKEY" \
  --export-tx
```

Paste the exported `programId`, `accounts`, and `dataBase64` into Squads v4 Transaction Builder,
verify the simulation output, and collect hardware signatures.

---

## 4. Program Upgrade Ceremony & Ossification Path

Every subsequent mainnet upgrade requires a scoped external audit (§3.5), green LiteSVM upgrade
test (`MARKETPLACE_BASELINE_SO=<live.so> cargo test --locked -p inference-marketplace --test upgrade`),
and green Kani proofs (`just verify-formal`).

1. Build reproducibly from the signed release tag: `just build-verifiable` and publish the `.so` SHA-256.
2. Upload the buffer with a throwaway uploader keypair:
   ```sh
   solana program write-buffer target/deploy/inference_marketplace.so --url <MAINNET_RPC>
   ```
3. **Immediately lock buffer authority to the Upgrade Squads Vault** (so bytes cannot change after signer review):
   ```sh
   solana program set-buffer-authority <BUFFER_PUBKEY> \
     --new-buffer-authority "$UPGRADE_SQUADS_VAULT" --url <MAINNET_RPC>
   ```
4. Create the Squads v4 `ProgramUpgrade` proposal targeting the program ID, `<BUFFER_PUBKEY>`, and spill address `$TREASURY_SQUADS_VAULT`.
5. **Independent signer verification checklist** (before approving on hardware wallet):
   - Confirm buffer authority == `$UPGRADE_SQUADS_VAULT`.
   - Rebuild locally from the signed git tag (`just build-verifiable`) and verify buffer bytecode SHA-256 matches.
   - Confirm program ID and spill address match.
6. Announce the queued upgrade publicly and wait out the timelock (`72h` beta / `7d` prod).
7. Execute the upgrade, re-verify via `solana-verify`, update the on-chain IDL, and run `verify-governance`.
8. **Ossification (optional final stage)**: Once the protocol is mature, make the program immutable:
   `solana program set-upgrade-authority <PROGRAM_ID> --final` via the Upgrade Squads Vault.

---

## 5. Real-Time Monitoring & Incident Response Playbooks (§8.1–§8.3)

### Mandatory version-controlled alerts (SLA: 15 min Critical, 1h High)
- Any `BPFLoaderUpgradeab1e` instruction referencing `ProgramData` or setting buffer authority to `$UPGRADE_SQUADS_VAULT`.
- Any Squads v4 `ProposalCreate`, `VaultTransactionCreate`, `ProposalApprove`, `ProposalExecute`, or config change on the Upgrade, Admin, Treasury, or Guardian multisigs.
- All `inference_marketplace` governance events: `ConfigInitialized`, `PausedChanged`, `FeeScheduled`, `VerifierChanged`, `ProviderBanChanged`, `CircuitBreakerChanged`, `GuardianChanged`, `CuratorChanged`, `TreasuryProposed`, `TreasuryChanged`, `AdminProposed`, `AdminChanged`.
- *(Note: `inference_marketplace` enforces classic SPL Token `Tokenkeg` USDC, structurally excluding Token-2022 transfer-hook upgrade risk.)*

### Quick-reference incident playbooks
- **Compromised `verifier`**: Guardian (`2-of-3`, `0s`) triggers `pause` → Admin (`3-of-5`) calls `set-verifier` (increments `verifier_epoch`, invalidating all old attestations) → Admin calls `resume`.
- **Compromised `curator`**: Guardian triggers `set-curator --disable` → Admin appoints replacement with `set-curator --curator <NEW_VAULT> --void` (invalidates all old grants).
- **Compromised `guardian`**: Admin (`3-of-5`) immediately calls `set-guardian --guardian <NEW_VAULT>` and restores `paused` / `circuit_breaker` if needed.
- **Unexpected inflow / anomaly**: Automatic `max_channel_deposit` / `window_inflow_cap` circuit breaker halts new `open_channel` deposits without affecting `settle` or `reclaim`; Guardian can tighten caps or `pause`.
- **Unauthorized `AdminProposed` / `TreasuryProposed` / `FeeScheduled`**: Admin cancels immediately (`propose-admin --cancel`, `propose-treasury --cancel`, or `fee --fee-bps <CURRENT_FEE>`), then rotates compromised multisig member hardware keys.
- **Rogue upgrade proposal**: Guardian triggers `pause`; publish emergency advisory so all buyers/providers settle and reclaim within the 7-day channel lifetime; honest Upgrade Squads signers reject/cancel proposal and rotate compromised keys.

---

## 6. On-Chain Account Rent & Compute Unit Reference (§3.5)

| Account | Bytes (incl. 8-byte discriminator) | Notes |
| --- | --- | --- |
| `Config` | `273` (`8 + 265`) | Versioned (`v1`), includes circuit breaker + 16B reserved |
| `GovernanceQueue` | `153` (`8 + 145`) | Versioned (`v1`), timelocked admin/treasury proposals + 64B reserved |
| `Provider` | `137` (`8 + 129`) | Includes 16B reserved |
| `ProviderStats` | `108` (`8 + 100`) | Saturating counters + 32B reserved |
| `ProviderTrust` | `1,096` (`8 + 1,088`) | Up to 8 grants + operator metadata |
| `LabelDef` | `89` (`8 + 81`) | Append-only label definition |
| `BuyerSequence` | `16` (`8 + 8`) | Strictly monotonic channel nonce |
| `Channel` | `186` (`8 + 178`) | Frozen across in-place upgrades; closed and rent refunded on `reclaim` |

Measured compute units (LiteSVM, 16 fixed key sets):
- `settle`: min `22,048`, mean `24,171`, max `34,208` CU
- `open_channel` (no label guard): min `18,478`, mean `21,119`, max `25,775` CU
- Two `require_label` guards: min `4,830`, mean `5,887`, max `9,372` CU
- `open_channel` behind two `require_label` guards: min `22,128`, mean `25,711`, max `30,336` CU

Re-measure exact compute units at any time with `just benchmark-cu`.
