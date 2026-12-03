# Tinfoil and the ZDR reference workload

## Problem

The metered REST API must keep the result private until the buyer signs the exact charge. Some providers have attestation and some only offer a zero-data-retention policy. The same reference workload should support both and let reviewers inspect the source, image inputs, retention settings, and test evidence.

## Usage

- A Tinfoil provider publishes a reviewed container release and registers an `attested-e2ee` manifest with `backend: "tinfoil"`, the configuration repository, and the expected release digest. The verifier approves that digest independently.
- A provider without a TEE runs the same workload under HTTPS and registers a `zde` manifest with an approved retention policy hash. Buyers select the existing tier through the bridge or SDK.
- Operators use the reference image and canary check in [deploy/zdr](../deploy/zdr/README.md).

## Shape

The manifest binds the attestation backend and the reviewed release. `createTinfoilFetch(deployment)` gives the existing client a verified fetch. `probeTinfoilEndpoint(deployment)` uses the same verification for provider admission. Tinfoil returns the verified TLS public-key pin. Each application connection uses that pin with a dedicated TLS connection. A request to the provider's public deployment descriptor checks the runtime manifest and chain before transmitting a prompt.

The image fixes the model executable and uses the existing one-shot process wrapper. Start and release stay in one provider process. The payment service owns the durable voucher journal and receives only payment fields. Runtime manifest data is injected after publishing the measured release so its pin can reference that release.

## Synthesis decision

Use the single provider image and existing REST contract. Adopt the split candidate's read-only filesystem, restricted payment egress, and canary evidence. A separate model service would add a second protocol and release artifact. Managed inference would require a new result-release agreement to support exact voucher release. No independently selectable non-OpenAI judge was available.

## Tradeoffs accepted

- One fixed, source-only model makes the reference workload inspectable. It is a small sentiment classifier intended for testing the provider flow.
- The result stays in process memory until release or expiry. The model runs once per request and carries no prompt cache.
- Attestation and the canary check cover a specific reviewed deployment. For a declared ZDR provider, buyers rely on that provider's policy and operating controls.

## Alternatives considered

An independently deployed model worker can enforce a stricter network boundary. It adds a second internal API, image, and deployment lifecycle. The reference model is small enough to review directly and the provider image limits egress to billing.

## Next implementation step

Add the backend to the existing manifest commitment, then use one Tinfoil verification path for the buyer and for admission.
