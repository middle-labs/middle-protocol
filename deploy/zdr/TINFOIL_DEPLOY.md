# Deploying Untethered Router on Tinfoil (AMD SEV-SNP) — Devnet Runbook

This runbook deploys the reference ZDR provider (`deploy/zdr/Dockerfile`) inside a Tinfoil AMD SEV-SNP Confidential VM and registers/attests it on Untethered Router devnet (`6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP`).

## Credential & Infrastructure Gates

Before running the deployment commands, ensure you have:
1. **Container registry push access** (e.g., GHCR) for publishing the `linux/amd64` digest-pinned `deploy/zdr/Dockerfile` image.
2. **Tinfoil CLI & API access**: `tinfoil` CLI installed and authenticated (`TINFOIL_API_KEY` set in your environment, never committed to git).
3. **Public Tinfoil configuration repository**: GitHub repo (e.g. `your-org/router-zdr`) containing your rendered `tinfoil-config.yml` so Tinfoil's Sigstore/transparency pipeline can measure the release digest.
4. **Devnet wallets** (outside git, under `~/.config/untethered-router/devnet/`):
   - Provider keypair (for `market register`)
   - Verifier keypair (`verifier.json`, for `market attest`)
   - Separate billing host running `untethered-router payments` over HTTPS (`ROUTER_BILLING_HOST`).

## Step-by-Step Deployment

### 1. Build, verify locally, and push digest-pinned `linux/amd64` image

```sh
docker build --platform linux/amd64 -f deploy/zdr/Dockerfile -t ghcr.io/<org>/router-zdr:devnet .
bash deploy/zdr/check.sh ghcr.io/<org>/router-zdr:devnet
docker push ghcr.io/<org>/router-zdr:devnet
# Capture the immutable @sha256:... digest:
IMAGE_REF="ghcr.io/<org>/router-zdr@$(docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/<org>/router-zdr:devnet | cut -d@ -f2)"
```

### 2. Render pinned `tinfoil-config.yml` and verify image digest

```sh
node scripts/tee-tinfoil.mjs --step verify-image --image "$IMAGE_REF"
node scripts/tee-tinfoil.mjs --step render-config \
  --cvm-version "<reviewed-tinfoil-cvm-version>" \
  --image "$IMAGE_REF" \
  --billing-host "payments.example.com" \
  --out /tmp/tinfoil-config.yml
```

Commit `/tmp/tinfoil-config.yml` as `tinfoil-config.yml` in your Tinfoil config repository (`<org>/router-zdr`) and trigger a Tinfoil release on an **AMD SEV-SNP** instance. Record the resulting 64-hex `releaseDigest` and enclave HTTPS endpoint.

### 3. Render v3 Tinfoil manifest & inject `ROUTER_MANIFEST_JSON` + `ROUTER_PAYMENT_TOKEN`

```sh
node scripts/tee-tinfoil.mjs --step render-manifest \
  --provider "<PROVIDER_PUBKEY>" \
  --endpoint "https://<enclave-host>" \
  --config-repo "<org>/router-zdr" \
  --release-digest "<64-hex-release-digest>" \
  --out /tmp/tinfoil-manifest.json
```

Configure the Tinfoil instance environment variable `ROUTER_MANIFEST_JSON` to the contents of `/tmp/tinfoil-manifest.json` and secret `ROUTER_PAYMENT_TOKEN` to a random >=24-byte token shared with your HTTPS `payments` service.

### 4. Register, probe hardware attestation, and admit on Devnet

```sh
export ANCHOR_PROVIDER_URL=https://api.devnet.solana.com
export MARKETPLACE_IDL=target/idl/inference_marketplace.json

node scripts/tee-tinfoil.mjs --step register \
  --manifest /tmp/tinfoil-manifest.json \
  --wallet ~/.config/untethered-router/devnet/provider.json --send

node scripts/tee-tinfoil.mjs --step probe --manifest /tmp/tinfoil-manifest.json

node scripts/tee-tinfoil.mjs --step attest \
  --manifest /tmp/tinfoil-manifest.json \
  --trusted-release-digest "<64-hex-release-digest>" \
  --wallet ~/.config/untethered-router/devnet/verifier.json --send
```

### 5. Optional: Curator `teesnp` Compliance Label

Once attested, the Curator 2-of-3 Squads v4 multisig can grant `teesnp` with the SHA-256 hash of the reviewed Tinfoil verification bundle (`offchain/cli.mjs label ... --authority <CURATOR_VAULT_PDA> --export-tx`).
