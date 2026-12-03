# Reference ZDR provider

This single image supports a declared-only provider over HTTPS and a Tinfoil provider behind an attested shim. It includes a small text sentiment model with all of its source and model parameters here. The model is a reference workload for testing retention and payment. It does not provide general chat or tools.

## Build and check

From the project root:

```sh
docker build --platform linux/amd64 -f deploy/zdr/Dockerfile -t untethered-router-zdr:local .
bash deploy/zdr/check.sh untethered-router-zdr:local
```

The check runs both provider modes in separate read-only Docker containers with no network. It sends synthetic requests through start and release, checks that result release requires the voucher, rejects replay, and inspects the billing payloads, logs, and filesystem changes against the pre-request snapshot. It checks Tinfoil's provider-side descriptor with a local TLS shim and a substitute TLS key. The test uses fixture billing and attestation. For real settlement, use the localnet verification skill.

Pin the image digest in the published deployment and include the workload source, lockfile, model source, configuration and evidence for that digest. This repository is licensed under the Apache-2.0 License (see [LICENSE](../../LICENSE)). The Tinfoil platform and CPU/GPU firmware are supplied separately.

## Declared ZDR over HTTPS

Use the existing `zde` manifest tier, with an independently reviewed policy hash. Set cache rates to zero for the reference model. The example [retention policy](./retention-policy.md) can be reviewed and hashed with `shasum -a 256 deploy/zdr/retention-policy.md`. The approval describes the operator's policy.

Run the payment authorizer separately with `npm run api -- payments`, the same manifest, and its own journal. Give the inference workload an HTTPS address for that service, with only the payment endpoints reachable. The payment listener binds loopback, so a separate TLS reverse proxy can expose it to the workload.

Place the manifest and TLS files in a read-only mount at `/config`. Supply `ROUTER_PAYMENT_TOKEN` and `ROUTER_PAYMENT_URL` in an environment file outside the release. Use a random payment token of at least 24 bytes. The TLS key must be readable by UID 1000 alone or an authorized group.

```sh
docker run --platform linux/amd64 --rm --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
  --memory 512m --pids-limit 192 -p 127.0.0.1:8443:8443 \
  --env-file /path/to/provider.env \
  --mount type=bind,source=/path/to/provider-config,target=/config,readonly \
  -e ROUTER_MANIFEST=/config/manifest.json \
  -e ROUTER_TLS_CERT=/config/tls.crt -e ROUTER_TLS_KEY=/config/tls.key \
  untethered-router-zdr:local
```

Apply your host's egress policy and keep request and response logging off at ingress. Admit with `market admit-zde --trusted-policy-hash HEX` and select `ROUTER_REQUIRED_TIER=zde` on the buyer bridge.

## Tinfoil

Use [tinfoil-config.example.yml](./tinfoil-config.example.yml) in a public Tinfoil configuration repo. Fill in the reviewed CVM version, published `linux/amd64` image digest, billing hostname, chain genesis hash, and marketplace program ID. Select an **AMD SEV-SNP** instance. The pinned JavaScript verifier supports that evidence format. The provider listens on port 8080 inside the enclave, behind the shim. Keep the shim's public ingress attested and do not expose the HTTP port separately.

Review the measured release and record the Tinfoil verification document's `releaseDigest` as hex without its `sha256:` prefix. The image digest is pinned separately in the config. Then set `ROUTER_MANIFEST_JSON` to the complete provider manifest as an instance variable. Keep the manifest outside the measured image and literal config because it refers to the release's digest. Set `ROUTER_PAYMENT_TOKEN` as a secret. Keep one provider process per endpoint because start and release share pending results in memory. Use this privacy fragment with your actual configuration repo and approved digest.

```json
{
  "tier": "attested-e2ee",
  "backend": "tinfoil",
  "configRepo": "your-org/router-zdr",
  "releaseDigest": "<64 lowercase hex characters>"
}
```

```sh
npm run market -- register --manifest provider.json --wallet "$PROVIDER_KEYPAIR" --send
npm run market -- probe --manifest provider.json
npm run market -- attest --manifest provider.json --trusted-release-digest "$APPROVED_RELEASE_DIGEST" \
  --wallet "$VERIFIER_KEYPAIR" --send
```

Buyers select `ROUTER_REQUIRED_TIER=attested-e2ee` as usual. The SDK checks the release and the app's marketplace binding, then pins the TLS key for the live request. Each connection checks the observed peer key. A software release change requires a new approved pin and a channel with the new terms. The recorded admission time is the local verification time. The Docker check demonstrates the application boundary, with hosted attestation and infrastructure behavior to validate on the exact deployed release. [Tinfoil configuration](https://docs.tinfoil.sh/containers/configuration) · [Tinfoil JavaScript verifier](https://docs.tinfoil.sh/sdk/javascript-sdk#what-the-verifier-checks)
