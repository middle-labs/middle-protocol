# Standalone Receipt Verifier (`apps/verify`)

A zero-dependency, cookie-free, network-isolated (`Content-Security-Policy: default-src 'none'`) browser and CLI verifier for Middle `TrustReceipt v1` payloads and SHA-256 evidence/policy files.

## Run Tests

```bash
npm run test:verify
```

## Open Locally

Serve `apps/verify/` with any static file server (e.g. `npx serve apps/verify`), paste a `TrustReceipt v1` JSON, and optionally select a downloaded policy or TEE attestation quote file to verify its SHA-256 digest offline.
