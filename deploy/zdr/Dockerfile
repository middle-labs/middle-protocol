FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c AS build
WORKDIR /router
COPY package.json package-lock.json tsconfig.json tsconfig.base.json ./
COPY packages/ packages/
COPY vendor/node-crypto-only/ vendor/node-crypto-only/
COPY apps/api/ apps/api/
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
WORKDIR /router
COPY --from=build /router /router
COPY deploy/zdr/start.sh deploy/zdr/model.mjs /router/zdr/
RUN chmod 0555 /router/zdr/start.sh /router/zdr/model.mjs
ENV NODE_ENV=production
ENV OPENSSL_CONF=/etc/ssl/openssl-pq.cnf
RUN mkdir -p /etc/ssl && printf '%s\n' \
      'openssl_conf = openssl_init' \
      '[openssl_init]' \
      'ssl_conf = ssl_sect' \
      '[ssl_sect]' \
      'system_default = system_default_sect' \
      '[system_default_sect]' \
      'MinProtocol = TLSv1.3' \
      'Groups = SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024:P-384' \
      'Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256' \
      > /etc/ssl/openssl-pq.cnf \
    && chmod 0644 /etc/ssl/openssl-pq.cnf
USER 1000:1000
ENTRYPOINT ["/router/zdr/start.sh"]
