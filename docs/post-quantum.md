# Post-quantum readiness

A protected route needs two independent settings. Require ML-KEM on the TLS connections that carry prompts. Require ML-DSA-87 at the payment authorizer and configure the buyer to co-sign. Existing channels remain usable on separate compatibility routes. A successful request or a TrustReceipt v1 alone does not establish either policy.

## Scope of protection

| Boundary | Enforcement | Remaining dependency |
| --- | --- | --- |
| Inference, ingress and remote payment HTTPS | Set `ROUTER_TLS_REQUIRE_PQ=true` on each participating process. Strict mode allows only TLS 1.3 with ML-KEM key exchange. | TLS certificate signatures, CA chains, and AWS Nitro or Tinfoil verification roots can remain classical. Local HTTP and enclave relays have their own trust boundaries. |
| Nitro | Native Rust transport requires ML-KEM. Strict Node clients need the native addon or Rust helper. Direct Python transport requires an SSL runtime with `set_groups` and the named KEM groups. | An incapable runtime must fail. Test the actual runtime and peer before cutover. |
| Buyer and authorizer | Set `ROUTER_REQUIRE_PQ_VOUCHERS=true` on each buyer and **on the authorizer**, including when embedded. Verification precedes journal acceptance. | The journal keeps the Ed25519 settlement voucher. It does not archive the off-chain proof. |
| Rust RPC and Postgres | Independently set `ROUTER_RPC_REQUIRE_PQ=true` and `DATABASE_TLS_REQUIRE_PQ=true` for compatible services. Use HTTPS RPC and a TLS database URL with `sslmode=require`. | Node Solana RPC, third-party SDK requests and external infrastructure need separate transport review. Rust permits loopback HTTP RPC. |
| Governance | The existing PqGuard adds a hash-based approval to guarded actions after activation. | Network transactions, upgrade authority, emergency paths and the underlying consensus remain separate dependencies. |

Use the pinned Node release in `.nvmrc`. Unset policy switches preserve compatibility. Set them explicitly to `true` or `false` in deployment configuration. The TLS policy covers key establishment, separate from the algorithm used to sign a certificate. See [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). These settings make no claim of module certification.

## Provision a channel

1. Generate a new key per channel outside the source tree. Back up the key and its salt together. The command creates a new file, refuses replacement and prints only the salt.

   ```sh
   umask 077
   export ROUTER_PQ_VOUCHER_KEY="$HOME/channel.pq.pem"
   node offchain/cli.mjs pq-keygen --out "$ROUTER_PQ_VOUCHER_KEY"
   ```

2. Set `ROUTER_PQ_VOUCHER_SALT` to the printed `pqSalt` value, 64 lowercase hex characters. Set `ROUTER_REQUIRE_PQ_VOUCHERS=true`. Run the normal `open` or `open-rings` simulation against the intended cluster. Check the channel commitment in the summary before funding. A top-up retains the original commitment.
3. Give the buyer bridge the same private PKCS#8 PEM file, readable only by its owner, and the same salt. Keep the Ed25519 channel wallet. The bridge checks the commitment before signing. Custom SDK wallets supply `wallet.pq` with the public key, salt and both signing callbacks.
4. Upgrade the authorizer before sending co-signed traffic. The internal commit endpoint needs space for two signatures, a public key and metadata. Its Rust limit is 32 KiB. Test a paid request that requires a second voucher. Confirm strict rejection when the proof is removed and check that the journal does not advance.

The channel ID is SHA-256 over the bytes of `UNTETHERED_PQ_CHANNEL_V2` followed by a zero byte, 32 genesis bytes, 2,592 raw public key bytes and 32 salt bytes. Encode the raw key and each 4,627-byte signature in canonical padded base64. The intent carries `pqPublicKey`, `pqSalt` and `pqSignature`. Each voucher carries its own `pqSignature`. Both algorithms sign the same canonical intent and the same 156-byte voucher message. Fixed-price requests have no intent and put all three fields on the voucher.

**Compatibility mode cannot detect removal of every proof field.** The channel ID is an opaque hash. Keep protected channels on strict authorizers. On failure, stop new traffic, reconcile accepted cumulative amounts and move to a known-good strict deployment. Rotate to a new channel for a lost or compromised key. Preserve the old wallet for closure and recovery. The on-chain program still accepts the original Ed25519 voucher format. Off-chain checks cannot prevent direct settlement with a forged Ed25519 signature.

## Keep governance keys single-use

Run `node offchain/pq-guard.mjs keygen --out /secure/guard.pq.json` on an offline signer. Use a single authoritative local file. The CLI takes an exclusive directory lock, writes and syncs the advanced counter, then emits the signature. A skipped or interrupted leaf is spent. Reserve capacity for root rotation well before exhaustion.

Never sign from a copied or rolled-back key. If a crash leaves a lock or pending file, stop all signers and reconcile the highest reserved index against independent records, including unpublished signatures. An on-chain bitmap records only submitted proofs. If reservation history is uncertain, keep the signer offline. Rehearse recovery and root rotation before enabling the irreversible guard.

## Local verification

Run `just check`, `just build`, `just test` and `just verify-formal`. The integration suite uses real local TLS, dual signatures and SQLite, with synthetic RPC accounts and model responses. Run `node --test scripts/pq-integration.test.mjs` to repeat it after building. Kani checks the modeled rules, including increment arithmetic and guard state. It does not prove the cryptography, operational key custody or deployment configuration.
