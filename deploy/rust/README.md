# AWS Nitro Enclave Deployment Runbook (Devnet)

This directory contains the reproducible Rust-only AWS Nitro Enclave image (`enclave.Dockerfile`), enclave entrypoint (`enclave-entrypoint.sh`), and v3 manifest template (`manifest.nitro.example.json`) for Untethered Router.

## Credential & Hardware Gates

Deploying a live AWS Nitro Enclave provider requires:
1. **AWS account & EC2 Nitro-enabled instance**: e.g., `c6i.xlarge` or `m6i.xlarge` launched with `--enclave-options Enabled=true`, `aws-nitro-enclaves-cli` (`nitro-cli`), Docker, and `socat` installed on Amazon Linux 2023 or Ubuntu.
2. **IAM Instance Profile Role**: attached to the EC2 host (used by Nitro to compute `PCR3`).
3. **Network ingress**: TCP port `8443` (or `443`) exposed on the EC2 security group with a DNS hostname matching your v3 Nitro manifest `endpoint` (TLS terminates inside the enclave with Nitro attestation binding, so use raw TCP pass-through on NLB or direct EC2 public DNS).
4. **Devnet wallets** (outside git, under `~/.config/untethered-router/devnet/`):
   - Provider keypair (for `market register`)
   - Verifier keypair (`verifier.json`, for `market attest`)

## Reproducible Build & Deployment Steps

### 1. Build the base Nitro enclave image & bake immutable config overlay

Because `nitro-cli run-enclave` does not pass runtime environment variables into an enclave, bake your non-secret manifest and `enclave.env` into a thin overlay image (which deterministically fixes `PCR0`):

```sh
bash scripts/tee-nitro.sh build-image untethered-nitro-enclave:base
```

Create an out-of-repo overlay directory with `manifest.json`, `enclave.env` (setting `ROUTER_CHAIN_GENESIS=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`, `ROUTER_PROGRAM_ID=6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP`, `ROUTER_PAYMENT_VSOCK_PORT=5001`, `ROUTER_PAYMENT_TOKEN=<random-24B-token>`, and your model backend settings), and build an EIF:

```sh
cat <<'DOCKERFILE' > /tmp/enclave-overlay.Dockerfile
FROM untethered-nitro-enclave:base
COPY --chown=1000:1000 manifest.json /router/config/manifest.json
COPY --chown=1000:1000 enclave.env /router/config/enclave.env
DOCKERFILE
docker build -f /tmp/enclave-overlay.Dockerfile -t untethered-nitro-enclave:devnet /path/to/enclave-config
bash scripts/tee-nitro.sh build-eif untethered-nitro-enclave:devnet untethered-nitro.eif untethered-nitro-pcrs.json
```

Record `PCR0` from `untethered-nitro-pcrs.json` and `PCR3` (either from `untethered-nitro-pcrs.json` if populated or `PCR3 = SHA384(zero_48 || SHA384(iam_role_arn))`). Fill both into your `manifest.nitro.json` (see `deploy/rust/manifest.nitro.example.json`).

### 2. Start parent payment authorizer, vsock relays, and enclave

On the EC2 parent host:

```sh
# 1. Start the parent payment authorizer on 127.0.0.1:5001
ROUTER_MANIFEST=/path/to/manifest.nitro.json \
ROUTER_PAYMENT_TOKEN="<same-24B-token>" \
ROUTER_VOUCHER_DB=/var/lib/untethered/vouchers.sqlite \
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
MARKETPLACE_IDL=target/idl/inference_marketplace.json \
  untethered-router payments &

# 2. Launch the Nitro enclave (e.g. CID 16)
nitro-cli run-enclave --cpu-count 2 --memory 2048 --enclave-cid 16 --eif-path untethered-nitro.eif

# 3. Start parent TCP<->VSOCK relays (port 8443 -> enclave:5000, enclave:5001 -> parent:5001)
bash scripts/tee-nitro.sh parent-relays --ingress-port 8443 --vsock-port 5000 --enclave-cid 16 --payment-port 5001
```

### 3. Register, probe attestation, and admit on Devnet

```sh
bash scripts/tee-nitro.sh register --manifest /path/to/manifest.nitro.json --wallet ~/.config/untethered-router/devnet/provider.json --send
bash scripts/tee-nitro.sh probe --manifest /path/to/manifest.nitro.json
bash scripts/tee-nitro.sh attest \
  --manifest /path/to/manifest.nitro.json \
  --trusted-pcr0 "<96-hex-pcr0>" \
  --trusted-pcr3 "<96-hex-pcr3>" \
  --wallet ~/.config/untethered-router/devnet/verifier.json --send
```
