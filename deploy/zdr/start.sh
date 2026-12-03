#!/bin/sh
set -eu
ulimit -c 0
unset NODE_OPTIONS NODE_PATH NODE_V8_COVERAGE NODE_COMPILE_CACHE NODE_DEBUG NODE_DEBUG_NATIVE
export ROUTER_MODEL_EXECUTABLE=/router/zdr/model.mjs
export ROUTER_BIND_ADDRESS=0.0.0.0
exec /usr/local/bin/node /router/apps/api/dist/main.js
