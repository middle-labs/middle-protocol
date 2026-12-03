#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${1:-untethered-router-zdr:local}
scratch=$(mktemp -d /tmp/router-zdr-check.XXXXXX)
scratch=$(cd "$scratch" && pwd -P)
container=
cleanup() {
  if [[ -n $container ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

# The private key and the request canaries are synthetic and only used here.
chmod 755 "$scratch"
openssl req -newkey rsa:2048 -x509 -sha256 -days 1 -nodes -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$scratch/key.pem" -out "$scratch/cert.pem" 2>"$scratch/openssl.log"
chmod 644 "$scratch/key.pem" "$scratch/cert.pem"

for mode in zde tinfoil; do
  if [[ "$mode" == tinfoil ]]; then
    privacy='{"tier":"attested-e2ee","backend":"tinfoil","configRepo":"fixture/router","releaseDigest":"1212121212121212121212121212121212121212121212121212121212121212"}'
  else
    privacy='{"tier":"zde","policyHash":"1212121212121212121212121212121212121212121212121212121212121212"}'
  fi
  # The reference model's request meters at 4: a minimum of 2 is quoted then released, a minimum of 4 is paid up front.
  for minimum in 2 4; do
    manifest="{\"version\":3,\"provider\":\"11111111111111111111111111111111\",\"endpoint\":\"https://127.0.0.1:8443\",\"model\":\"sentiment-test\",\"privacy\":$privacy,\"prices\":{\"input\":\"1000000\",\"output\":\"2000000\",\"cacheRead\":\"0\",\"cacheWrite\":\"0\"},\"minimumCharge\":\"$minimum\"}"
    container=$(docker run --platform linux/amd64 --detach --network none --ipc none --read-only --cap-drop ALL \
      --security-opt no-new-privileges --memory 256m --pids-limit 96 \
      --mount "type=bind,source=$scratch,target=/fixtures,readonly" \
      --mount "type=bind,source=$PWD/deploy/zdr/check.mjs,target=/check.mjs,readonly" \
      -e "ROUTER_MANIFEST_JSON=$manifest" -e "VERIFY_MODE=$mode" \
      -e ROUTER_PAYMENT_TOKEN=fixture-token-for-local-verification \
      -e ROUTER_PAYMENT_URL=http://127.0.0.1:5001 \
      -e ROUTER_CHAIN_GENESIS=11111111111111111111111111111111 \
      -e ROUTER_PROGRAM_ID=11111111111111111111111111111111 \
      -e ROUTER_TLS_CERT=/fixtures/cert.pem -e ROUTER_TLS_KEY=/fixtures/key.pem \
      -e NODE_EXTRA_CA_CERTS=/fixtures/cert.pem "$image")

    docker diff "$container" | sort >"$scratch/files.before"
    if ! docker exec "$container" node /check.mjs >"$scratch/result.json"; then
      docker logs "$container" >&2
      exit 1
    fi
    docker logs "$container" >"$scratch/provider.log" 2>&1
    docker diff "$container" | sort >"$scratch/files.after"
    diff -u "$scratch/files.before" "$scratch/files.after"
    if grep -Eiq 'zdrmarker|"positive"|"negative"|excellent|terrible' "$scratch/provider.log"; then
      echo "Test content appeared in provider logs" >&2
      exit 1
    fi
    cat "$scratch/result.json"
    echo "$mode, minimumCharge $minimum: no new filesystem changes or canary content in provider logs"
    docker rm -f "$container" >/dev/null
    container=
  done
done
