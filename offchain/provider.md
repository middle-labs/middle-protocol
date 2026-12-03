# Nitro inference provider

The `sentiment-v1` worker classifies English text with a small, fixed multinomial naive Bayes model in an AWS Nitro Enclave. It serves one request per process. Request and result bodies live in enclave memory and leave the enclave only over the requesting client's attested TLS connection. The parent instance forwards encrypted bytes and authorizes payment using only the genesis hash, program and account addresses, and signed cumulative voucher. It can observe connection metadata such as timing and size.

## Build and run the enclave

Use a Nitro Enclaves-enabled Linux EC2 instance with Docker, Nitro CLI, and `socat` with VSOCK support. Attach an instance profile with a provider-specific IAM role and restrict who can attach that role to other instances. From the repository root on the instance, build and run the worker. [AWS Linux development guide](https://docs.aws.amazon.com/enclaves/latest/user/developing-applications-linux.html)

```sh
docker build -f offchain/provider.Dockerfile -t untethered-nitro:local .
nitro-cli build-enclave --docker-uri untethered-nitro:local --output-file untethered.eif
nitro-cli run-enclave --eif-path untethered.eif --enclave-cid 16 --cpu-count 2 --memory 512
```

Use `Measurements.PCR0` from the build output as the reviewed image measurement. Derive PCR3 from the full IAM role ARN, including the role path when present. The verifier and clients must get the approved measurements through the marketplace's provider policy. Debug enclaves produce an all-zero PCR0 and fail verification. [AWS measurement reference](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html)

```sh
python3 -c 'import hashlib,sys; print(hashlib.sha384(bytes(48) + sys.argv[1].encode()).hexdigest())' "$PROVIDER_ROLE_ARN"
```

Run the marketplace payment authorizer on loopback TCP port 5001. Run each of these relays on the parent instance. The public relay forwards raw TLS bytes to the enclave, which generates each session key internally. [AWS VSOCK networking guide](https://docs.aws.amazon.com/enclaves/latest/user/enclave-networking.html)

```sh
socat -T 20 TCP-LISTEN:8443,reuseaddr,fork VSOCK-CONNECT:16:5000
socat -T 20 VSOCK-LISTEN:5001,fork TCP:127.0.0.1:5001
```

## Verify the endpoint

```sh
python3 -m venv .venv
.venv/bin/pip install -r offchain/provider.requirements.txt
.venv/bin/python offchain/tee.py --host "$PROVIDER_HOST" --port 8443 \
  --network "$SOLANA_GENESIS_HASH" --program "$MARKETPLACE_PROGRAM" \
  --provider "$PROVIDER_ADDRESS" --channel "$CHANNEL_ADDRESS" \
  --pcr0 "$PROVIDER_PCR0" --pcr3 "$PROVIDER_PCR3" --probe
```

The probe emits the evidence SHA-256 and attestation timestamp. An inference session independently verifies a fresh AWS-signed quote against the pinned AWS root, approved PCR0 and PCR3, challenge nonce, network and addresses, and the peer public key of the existing TLS session. Only after these checks does the client send the JSON request on that socket. [AWS Nitro attestation verification](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html)

The Python client accepts the `prompt` and a `voucher` object through stdin. The voucher contains `cumulativeUnits` as a decimal string and `signature` as canonical base64. It returns `label` and `confidence` through stdout. A valid prompt is at most 8 KiB of UTF-8 and the complete JSON frame is at most 16 KiB. The enclave makes the authorization call before evaluating the model. A voucher can be accepted before the encrypted result reaches the client, for example if the connection drops.

```sh
.venv/bin/python -m unittest discover -s offchain -p tee_test.py -v
```
