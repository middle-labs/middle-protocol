# Reference zero-data-retention policy

This policy applies to the digest-pinned Untethered Router reference inference workload and the operator's ingress.

- The process parses prompt, message, and output content in memory. It holds the result only while waiting for voucher confirmation, for up to 30 seconds after generation. The result is released once. Expiry or restart drops the pending result.
- The model runs once for each operation, with a fixed executable, a limited environment, and zero cache-read or cache-write usage. The workload uses no persistent content volumes, swap, core dumps, payload tracing, debug endpoints, or request and response body logging.
- The provider sends signed spend intents and vouchers to its separate payment service. That service may retain billing metadata and the latest redeemable voucher. Solana records payment and settlement metadata.
- The operator runs the published image with a read-only root, limits egress to billing, and applies the same content-handling rules to ingress and infrastructure. An operator claiming this policy documents the deployment and the canary check for its image digest.
- The canary provides observed evidence for the tested paths and artefacts. A hardware attestation can bind those controls to an approved deployment. For a declared-only provider, the buyer relies on the operator's policy and its enforcement.
