#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Helper for reproducible AWS Nitro Enclave EIF builds, parent vsock relays, and devnet registration.
set -euo pipefail
cd "$(dirname "$0")/../.."

usage() {
  cat <<'EOF'
Usage:
  scripts/tee-nitro.sh build-image [IMAGE_TAG]
  scripts/tee-nitro.sh build-eif [IMAGE_TAG] [EIF_OUT] [PCR_JSON_OUT]
  scripts/tee-nitro.sh parent-relays [--ingress-port 8443] [--vsock-port 5000] [--enclave-cid 16] [--payment-port 5001]
  scripts/tee-nitro.sh register --manifest FILE --wallet FILE [--send]
  scripts/tee-nitro.sh probe --manifest FILE
  scripts/tee-nitro.sh attest --manifest FILE --trusted-pcr0 HEX --trusted-pcr3 HEX --wallet FILE [--send]
EOF
}

cmd=${1:-}
if [[ -z "$cmd" || "$cmd" == "-h" || "$cmd" == "--help" ]]; then
  usage
  exit 0
fi
shift

export ANCHOR_PROVIDER_URL="${ANCHOR_PROVIDER_URL:-https://api.devnet.solana.com}"
export MARKETPLACE_IDL="${MARKETPLACE_IDL:-$PWD/target/idl/inference_marketplace.json}"

case "$cmd" in
  build-image)
    tag=${1:-untethered-nitro-enclave:devnet}
    docker build --platform linux/amd64 -f deploy/rust/enclave.Dockerfile -t "$tag" .
    ;;
  build-eif)
    tag=${1:-untethered-nitro-enclave:devnet}
    eif=${2:-untethered-nitro.eif}
    pcr_json=${3:-untethered-nitro-pcrs.json}
    command -v nitro-cli >/dev/null 2>&1 || { echo "nitro-cli is required on an AWS Nitro EC2 host" >&2; exit 1; }
    nitro-cli build-enclave --docker-uri "$tag" --output-file "$eif" | tee "$pcr_json"
    echo "Extracted measurements (PCR0 / PCR3) -> $pcr_json"
    ;;
  parent-relays)
    ingress_port=8443
    vsock_port=5000
    enclave_cid=16
    payment_port=5001
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --ingress-port) ingress_port=$2; shift 2 ;;
        --vsock-port) vsock_port=$2; shift 2 ;;
        --enclave-cid) enclave_cid=$2; shift 2 ;;
        --payment-port) payment_port=$2; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 1 ;;
      esac
    done
    command -v socat >/dev/null 2>&1 || { echo "socat is required on the parent EC2 host" >&2; exit 1; }
    trap 'kill 0 >/dev/null 2>&1 || true' EXIT INT TERM
    echo "Starting parent ingress relay 0.0.0.0:${ingress_port} -> vsock:${enclave_cid}:${vsock_port}"
    socat "TCP-LISTEN:${ingress_port},reuseaddr,fork" "VSOCK-CONNECT:${enclave_cid}:${vsock_port}" &
    echo "Starting parent payment relay vsock:${payment_port} -> 127.0.0.1:${payment_port}"
    socat "VSOCK-LISTEN:${payment_port},reuseaddr,fork" "TCP:127.0.0.1:${payment_port}" &
    wait
    ;;
  register|probe|attest)
    npm run market -- "$cmd" "$@"
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
