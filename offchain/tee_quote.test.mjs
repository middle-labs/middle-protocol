// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { X509Certificate, createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkServerIdentity } from 'node:tls';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';
import {
  AttestationError,
  PredicateType,
  compareMeasurements,
  hashAttestationDocument,
  verifyAttestation,
  verifyCertificate,
} from '@tinfoilsh/verifier';
import { hashManifest } from '@untethered-router/protocol';
import { TINFOIL_DEPLOYMENT_PATH, loadNativeTransport } from '../packages/transport/dist/index.js';
import { connectTinfoil } from '../packages/transport/dist/tinfoil.js';

const NITRO_ROOT_SHA256 = '641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b';
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(value >> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += B32[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

function encodeDcodeSans(bytes, prefix, domain, chunkSize = 50) {
  const b32 = base32Encode(bytes);
  const sans = [];
  for (let i = 0, idx = 0; i < b32.length; i += chunkSize, idx++) {
    const labelIdx = String(idx).padStart(2, '0');
    sans.push(`${labelIdx}${b32.slice(i, i + chunkSize)}.${prefix}.${domain}`);
  }
  return sans;
}

function generateSelfSignedCertPem(commonName, dnsSans) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const sanExt = `subjectAltName=${dnsSans.map((d) => `DNS:${d}`).join(',')}`;
  const dir = mkdtempSync(join(tmpdir(), 'tee-quote-cert-'));
  try {
    const keyPath = join(dir, 'key.pem');
    writeFileSync(keyPath, keyPem, { mode: 0o600 });
    const certPem = execFileSync(
      'openssl',
      [
        'req', '-new', '-x509',
        '-key', keyPath,
        '-days', '1',
        '-subj', `/CN=${commonName}`,
        '-addext', sanExt,
        '-out', '-',
      ],
      { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] },
    );
    return { keyPem, certPem };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function buildValidSevSnpReportBytes() {
  const buf = Buffer.alloc(1184, 0);
  buf.writeUInt32LE(2, 0x00); // version = 2 (Genoa)
  buf.writeUInt32LE(1, 0x04); // guestSvn
  buf.writeBigUInt64LE(1n << 17n, 0x08); // policy: reserved bit 17 = 1, upper bits 0
  buf.writeUInt32LE(1, 0x34); // signatureAlgo = 1 (ECDSA P-384 SHA-384)
  buf.writeUInt32LE(0, 0x48); // signerInfo: signingKey = 0 (VcekReportSigner)
  Buffer.alloc(32, 0xaa).copy(buf, 0x50); // reportData[0..32] = tlsKeyFp
  Buffer.alloc(32, 0xbb).copy(buf, 0x70); // reportData[32..64] = hpkePublicKey
  Buffer.alloc(48, 0xcc).copy(buf, 0x90); // measurement (48 bytes)
  return buf;
}

test('offchain/tee-nitro-root.pem is a valid self-signed AWS Nitro root matching pinned SHA-256', () => {
  const pem = readFileSync(new URL('./tee-nitro-root.pem', import.meta.url));
  const cert = new X509Certificate(pem);
  const sha256 = cert.fingerprint256.replaceAll(':', '').toLowerCase();
  assert.equal(sha256, NITRO_ROOT_SHA256);
  assert.match(cert.subject, /CN=aws\.nitro-enclaves/);
  assert.equal(cert.ca, true);
  assert.equal(cert.verify(cert.publicKey), true);
  assert.ok(Date.parse(cert.validTo) > Date.now());
});

test('@tinfoilsh/verifier verifies X.509 SAN HPKE/hatt bindings and measurements, and rejects tampering', async () => {
  const domain = 'enclave.example.com';
  const hpkeKey = randomBytes(32);
  const hpkeHex = hpkeKey.toString('hex');
  const reportBytes = buildValidSevSnpReportBytes();
  const doc = {
    format: PredicateType.SevGuestV2,
    body: gzipSync(reportBytes).toString('base64'),
  };
  const computedDocHash = await hashAttestationDocument(doc);
  const expectedDocHash = createHash('sha256').update(doc.format + doc.body).digest('hex');
  assert.equal(computedDocHash, expectedDocHash);

  const dnsSans = [
    domain,
    ...encodeDcodeSans(hpkeKey, 'hpke', domain),
    ...encodeDcodeSans(Buffer.from(computedDocHash, 'utf8'), 'hatt', domain),
  ];
  const { certPem } = generateSelfSignedCertPem(domain, dnsSans);

  const verified = await verifyCertificate(certPem, domain, doc, hpkeHex);
  assert.equal(verified.hpkePublicKey, hpkeHex);
  assert.equal(verified.attestationHash, computedDocHash);
  assert.ok(verified.dnsNames.includes(domain));

  // Negative certificate binding cases
  await assert.rejects(
    () => verifyCertificate(certPem, 'other.example.com', doc, hpkeHex),
    AttestationError,
  );
  await assert.rejects(
    () => verifyCertificate(certPem, domain, doc, 'ff'.repeat(32)),
    AttestationError,
  );
  await assert.rejects(
    () => verifyCertificate(certPem, domain, { ...doc, body: gzipSync(Buffer.alloc(1184, 1)).toString('base64') }, hpkeHex),
    AttestationError,
  );

  // Measurement comparison (cross-platform SevGuestV2 <-> SnpTdxMultiplatformV1)
  const snpReg = 'ab'.repeat(48);
  compareMeasurements(
    { type: PredicateType.SevGuestV2, registers: [snpReg] },
    { type: PredicateType.SnpTdxMultiplatformV1, registers: [snpReg, '11'.repeat(48), '22'.repeat(48)] },
  );
  assert.throws(
    () => compareMeasurements(
      { type: PredicateType.SevGuestV2, registers: [snpReg] },
      { type: PredicateType.SevGuestV2, registers: ['cd'.repeat(48)] },
    ),
    AttestationError,
  );

  // Real SEV-SNP Guest V2 parser + AMD Genoa ARK/ASK/VCEK verification rejects forged VCEK & truncated reports
  const { certPem: forgedVcekPem } = generateSelfSignedCertPem('Forged VCEK', ['vcek.example.com']);
  const forgedVcekDerB64 = new X509Certificate(forgedVcekPem).raw.toString('base64');
  await assert.rejects(() => verifyAttestation(doc, forgedVcekDerB64));
  await assert.rejects(
    () => verifyAttestation({ format: PredicateType.SevGuestV2, body: gzipSync(Buffer.alloc(100)).toString('base64') }, forgedVcekDerB64),
    AttestationError,
  );
  await assert.rejects(
    () => verifyAttestation({ format: 'https://tinfoil.sh/predicate/unknown/v0', body: doc.body }, forgedVcekDerB64),
    AttestationError,
  );
});

test('connectTinfoil enforces TLS 1.3 SPKI pinning and deployment binding over live HTTPS', async () => {
  const { keyPem, certPem } = generateSelfSignedCertPem('localhost', ['localhost', '127.0.0.1']);
  const cert = new X509Certificate(certPem);
  const spkiSha256 = createHash('sha256')
    .update(cert.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');

  const manifestHash = '12'.repeat(32);
  const releaseDigest = '34'.repeat(32);
  const network = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
  const program = '6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP';

  let servedProgram = program;
  const server = createHttpsServer({ key: keyPem, cert: certPem, minVersion: 'TLSv1.3' }, (req, res) => {
    if (req.url === TINFOIL_DEPLOYMENT_PATH) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ network, program: servedProgram, manifestHash }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const endpoint = `https://localhost:${port}`;
    const cfg = {
      endpoint,
      configRepo: 'untethered-router/zdr-test',
      releaseDigest,
      network,
      program,
      manifestHash,
    };

    const verifyStub = async () => ({
      securityVerified: true,
      configRepo: cfg.configRepo,
      enclaveHost: `localhost:${port}`,
      releaseDigest,
      tlsPublicKey: spkiSha256,
      enclaveFingerprint: 'fp-test-1',
    });

    const httpsPinnedSend = async (req, expectedSpki) => {
      const { request } = await import('node:https');
      return new Promise((resolve, reject) => {
        const outgoing = request(
          req.url,
          {
            method: req.method,
            ca: certPem,
            minVersion: 'TLSv1.3',
            rejectUnauthorized: true,
            agent: false,
            checkServerIdentity(host, peerCert) {
              const idErr = checkServerIdentity(host, peerCert);
              if (idErr) return idErr;
              const observed = createHash('sha256')
                .update(new X509Certificate(peerCert.raw).publicKey.export({ type: 'spki', format: 'der' }))
                .digest('hex');
              if (observed !== expectedSpki) {
                return new Error('Tinfoil TLS key differs from the verified key');
              }
            },
          },
          (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
              resolve(new Response(Buffer.concat(chunks), { status: res.statusCode ?? 500 }));
            });
          },
        );
        outgoing.on('error', reject);
        outgoing.end();
      });
    };

    const result = await connectTinfoil(cfg, verifyStub, httpsPinnedSend)(AbortSignal.timeout(5_000));
    assert.equal(result.publicKey, spkiSha256);
    assert.match(result.evidenceHash, /^[0-9a-f]{64}$/);

    // All-zero tlsPublicKey must be rejected before TLS handshake
    await assert.rejects(
      () => connectTinfoil(
        cfg,
        async () => ({ ...(await verifyStub()), tlsPublicKey: '00'.repeat(32) }),
        httpsPinnedSend,
      )(AbortSignal.timeout(5_000)),
      /Tinfoil deployment does not match the approved release/,
    );

    // Key substitution (non-zero SPKI mismatch) must fail TLS handshake
    const mismatchedSpki = spkiSha256 === 'ff'.repeat(32) ? 'ee'.repeat(32) : 'ff'.repeat(32);
    await assert.rejects(
      () => connectTinfoil(
        cfg,
        async () => ({ ...(await verifyStub()), tlsPublicKey: mismatchedSpki }),
        httpsPinnedSend,
      )(AbortSignal.timeout(5_000)),
      /Tinfoil TLS key differs/,
    );

    // Deployment binding mismatch in /v1/router/deployment must fail
    servedProgram = '11111111111111111111111111111111';
    await assert.rejects(
      () => connectTinfoil(cfg, verifyStub, httpsPinnedSend)(AbortSignal.timeout(5_000)),
      /does not match the marketplace/,
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('native transport hashManifest matches protocol hashManifest for Nitro and Tinfoil v3 manifests', (t) => {
  const native = loadNativeTransport();
  if (!native) {
    if (process.env.REQUIRE_NATIVE_TRANSPORT === '1') {
      assert.fail('packages/transport/native/untethered_transport.node is required');
    }
    t.skip('native addon not built');
    return;
  }

  const nitroManifest = {
    version: 3,
    provider: 'DzcFwNKj8XUosomEXaz6dn5yiQdh6oCKy37yZvGwCUgM',
    endpoint: 'https://nitro.example.com:8443',
    model: 'deepseek-v4.1-flash',
    prices: { input: '290000', output: '990000', cacheRead: '0', cacheWrite: '0' },
    minimumCharge: '200',
    privacy: {
      tier: 'attested-e2ee',
      pcr0: 'aa'.repeat(48),
      pcr3: 'bb'.repeat(48),
    },
  };
  const tinfoilManifest = {
    ...nitroManifest,
    endpoint: 'https://tinfoil.example.com',
    privacy: {
      tier: 'attested-e2ee',
      backend: 'tinfoil',
      configRepo: 'example/router-zdr',
      releaseDigest: 'cc'.repeat(32),
    },
  };

  for (const m of [nitroManifest, tinfoilManifest]) {
    assert.equal(native.hashManifest(JSON.stringify(m)), hashManifest(m).toString('hex'));
  }
});

test('scripts/tee-tinfoil.mjs rejects control chars, newlines, and YAML/template injection in render-config', () => {
  const validImage = 'ghcr.io/example/router-zdr@sha256:' + 'a'.repeat(64);
  const runRender = (extraArgs) => spawnSync(
    process.execPath,
    [
      'scripts/tee-tinfoil.mjs',
      '--step', 'render-config',
      '--image', validImage,
      '--cvm-version', 'v0.3.2',
      '--billing-host', 'payments.example.com',
      ...extraArgs,
    ],
    { encoding: 'utf8' },
  );

  const ok = runRender([]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /cvm-version: "v0\.3\.2"/);
  assert.doesNotMatch(ok.stdout, /\$\{TINFOIL_CVM_VERSION\}/);

  const invalidCases = [
    ['--cvm-version', 'v1"\n  evil: true\n  x: "'],
    ['--cvm-version', 'v1$&'],
    ['--cvm-version', 'v1\x1b[31m'],
    ['--cvm-version', 'v1\r'],
    ['--chain-genesis', 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"\nevil: 1'],
    ['--chain-genesis', 'not-base58!'],
    ['--program-id', '6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP:bad'],
    ['--billing-host', 'payments.example.com\n- evil.host'],
    ['--image', 'ghcr.io/example/router-zdr:latest'],
  ];

  for (const [flag, badVal] of invalidCases) {
    const res = runRender([flag, badVal]);
    assert.notEqual(res.status, 0, `expected ${flag}=${JSON.stringify(badVal)} to be rejected`);
  }
});
