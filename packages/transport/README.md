# Untethered Router attested HTTPS

This package exposes one pinned-origin fetch transport and a public attestation
probe. It authenticates the current TLS connection using a fresh AWS Nitro
quote before it sends any HTTP request, including headers. It supports HTTP
JSON or SSE responses over the same connection.

By default, `@untethered-router/transport` loads its native Rust Node-API addon
(`native/untethered_transport.node`, built via `npm run build:native` from
`crates/untethered-transport-napi` and `crates/untethered-nitro`) and runs TLS 1.3
+ AWS Nitro COSE/X.509 attestation verification directly in-process with no Python
runtime or per-request subprocess spawns. If the native addon is not built for the
current platform, it falls back to the `untethered-nitro` CLI binary (`UNTETHERED_NITRO_BIN`)
or the packaged Python helper (`UNTETHERED_PYTHON`, `offchain/provider.requirements.txt`).

The approved endpoint is an HTTPS origin with no path. Deployment configuration
supplies the network genesis hash, program, provider, manifest SHA-256 and
independently approved PCR0 and PCR3. Each request uses a fresh TLS 1.3
connection, including token counting and result release. Redirects and
plain HTTPS fallback are rejected.

On a Nitro enclave image, either run the unified Rust provider with direct
in-process Nitro TLS termination (`untethered-router serve --attested-vsock-port 5000`),
or run the companion Rust ingress in front of a Unix socket:

    untethered-nitro --serve /run/router/inference.sock --port 5000 \
      --network "$GENESIS" --program "$PROGRAM" --provider "$PROVIDER" --manifest-hash "$MANIFEST_HASH"

Use a TCP-to-VSOCK byte relay on the parent instance. The TLS private key stays
inside the measured enclave. Keep the parent separate from the Unix socket.
The API needs an attestation-aware SDK or its buyer-side bridge.
