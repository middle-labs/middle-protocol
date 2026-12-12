# Metered inference API

## Usage

Clients can use the Anthropic or OpenAI SDK with the buyer's REST bridge. The scoped SDKs also provide the authenticated transport in-process. The buyer supplies a funded channel, its wallet signer, a maximum USDC charge per call, and an explicit privacy tier. The provider uses one measured local model service for both wire formats.

The Rust Lyber adapter forwards an optional `reasoning_effort` on Chat Completions requests, including streams. Omit it to use the model default. On models that support it, `"none"` skips reasoning before the visible reply. Check the upstream model’s supported values before selecting an effort. The output limit still applies to the complete generation.

## Shape

- `packages/protocol` owns the Effect schemas, manifest commitment, disjoint token billing, the charge rule and the two router paths.
- `packages/transport` authenticates the encrypted HTTP endpoint before sending a private request. The declared ZDE route uses ordinary WebPKI HTTPS.
- `packages/client` owns the buyer's payment position: the spend intent, the two vouchers of a request, and recovery when a reply is lost. The two vendor SDK adapters share this path.
- `apps/api` owns native dialects, local model invocation, and one short-lived quoted result per channel. The escrow program still settles a buyer's signed cumulative total. Its manifest hash commits to the tier, the USDC rates and the minimum charge.
- A request costs the metered price or the manifest's minimum charge, whichever is larger. The buyer sends the prompt with a spend intent and a voucher for the minimum charge. The provider journals that voucher before it runs the model. If the charge equals the minimum, the answer returns in the same call. Otherwise the provider returns the usage and the charge, the buyer verifies the charge against the manifest and signs a voucher for the exact total, and the provider releases the response only after atomic voucher acceptance.
- The spend intent caps the request and cannot settle a payment. Every reply sent after the first voucher is journaled reports the provider's journal position. The buyer adopts a reported position only if it signed that amount, and stops paying once unanswered charges reach its maximum charge.
- A channel whose quote is not paid in full is paused for a doubling interval, from 30 seconds to one hour. Quotes expire in memory. No response replay cache.

## Synthesis

Normalize both REST dialects into a single measured runtime, billing path and privacy check. Protocol-native upstream passthrough would duplicate policy and metering, and would delegate prompt access outside the enclave for an attested provider. Direct attested TLS already establishes the right provider edge boundary. It also avoids taking on a second application-encryption stack. The first payment flow uses buffered, bounded output with native SSE framing after confirmation. It trades first-token latency for an exact charge without a redeemable maximum voucher.

The minimum charge is the redeemable commitment taken before generation. It is the one amount a buyer can verify against the manifest without asking the provider, so a request needs no more calls than before. The alternative was a provider-quoted input charge paid in a third call. That amount scales with the prompt, but it is close to zero for a short prompt with a long answer, and it costs one more attested connection per request.

## Tradeoffs accepted

- A small request pays the minimum charge.
- A buyer who abandons a quote has paid the minimum charge and has learned the output token count. The pause limits how often.
- An honest provider failure after the first voucher costs the buyer the minimum charge. Vouchers are cumulative, so there is no refund.
- Version 2 manifests, and channels opened against them, no longer match.

## Privacy

Attested E2EE verifies the approved image and exact TLS key before sending inference or payment data. ZDE is an explicit zero-retention policy tier that uses HTTPS and trusts the provider with plaintext. Each tier has an independent admission proof of the corresponding kind. The strict path has no privacy fallback. Public funding and settlement expose their chain metadata. Cache reads and writes are priced independently when a policy allows the reported cache usage. Customer prompts, outputs, and warm conversation state are not persisted.
