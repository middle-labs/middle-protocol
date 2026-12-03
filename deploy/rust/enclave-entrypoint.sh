#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ -f /router/config/enclave.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source /router/config/enclave.env
  set +a
fi

if [[ -z "${ROUTER_MANIFEST:-}" && -z "${ROUTER_MANIFEST_JSON:-}" && -f /router/config/manifest.json ]]; then
  export ROUTER_MANIFEST=/router/config/manifest.json
fi

if [[ -n "${ROUTER_PAYMENT_VSOCK_PORT:-}" ]]; then
  local_port="${ROUTER_PAYMENT_LOCAL_PORT:-5001}"
  socat "TCP-LISTEN:${local_port},bind=127.0.0.1,reuseaddr,fork" "VSOCK-CONNECT:3:${ROUTER_PAYMENT_VSOCK_PORT}" &
  if [[ -z "${ROUTER_PAYMENT_URL:-}" ]]; then
    export ROUTER_PAYMENT_URL="http://127.0.0.1:${local_port}"
  fi
fi

if [[ -n "${ROUTER_LYBER_VSOCK_PORT:-}" ]]; then
  lyber_port="${ROUTER_LYBER_LOCAL_PORT:-5002}"
  socat "TCP-LISTEN:${lyber_port},bind=127.0.0.1,reuseaddr,fork" "VSOCK-CONNECT:3:${ROUTER_LYBER_VSOCK_PORT}" &
  : "${LYBER_BASE_URL:=http://127.0.0.1:${lyber_port}/v1}"
  export LYBER_BASE_URL
fi

exec /usr/local/bin/untethered-router serve --attested-vsock-port "${ROUTER_VSOCK_PORT:-5000}" "$@"
