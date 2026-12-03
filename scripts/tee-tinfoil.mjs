#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Tinfoil AMD SEV-SNP deployment & devnet registration helper.
 *
 * Steps:
 *   --step verify-image     Validate immutable @sha256:... image reference
 *   --step render-config    Render deploy/zdr/tinfoil-config.yml with pinned parameters
 *   --step render-manifest  Render canonical v3 attested-e2ee Tinfoil manifest + manifestHash
 *   --step register         Run `npm run market -- register`
 *   --step probe            Run `npm run market -- probe`
 *   --step attest           Run `npm run market -- attest --trusted-release-digest ...`
 */
import { spawnSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { decodeManifest, hashManifest } from '@untethered-router/protocol';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TEMPLATE_PATH = resolve(REPO_ROOT, 'deploy/zdr/tinfoil-config.yml');
const DEFAULT_CHAIN_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
const DEFAULT_PROGRAM_ID = '6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP';

function requireArg(values, name) {
  if (!values[name]) {
    throw new Error(`Missing required --${name}`);
  }
  return values[name];
}

function validateImageRef(imageRef) {
  if (typeof imageRef !== 'string' || /[\x00-\x1f\x7f]/.test(imageRef)) {
    throw new Error(`Invalid image reference: contains control characters`);
  }
  const match = /^([a-z0-9.-]+(?:\/[a-z0-9._-]+)+)@sha256:([0-9a-f]{64})$/i.exec(imageRef);
  if (!match) {
    throw new Error(`Image reference must be digest-pinned (<registry>/<repo>@sha256:<64-hex>): ${imageRef}`);
  }
  return { repository: match[1], digest: match[2].toLowerCase() };
}

function validateSafeTemplateParam(name, value, pattern, hint) {
  if (typeof value !== 'string' || value.length === 0 || /[\x00-\x1f\x7f\r\n$`"'\\#:{}\[\]&*!|>%@]/.test(value)) {
    throw new Error(`Invalid --${name}: disallowed or control characters`);
  }
  if (!pattern.test(value)) {
    throw new Error(`Invalid --${name} (${hint}): ${value}`);
  }
  return value;
}

function runMarket(args) {
  const res = spawnSync('npm', ['run', 'market', '--', ...args], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
    env: {
      ANCHOR_PROVIDER_URL: 'https://api.devnet.solana.com',
      MARKETPLACE_IDL: resolve(REPO_ROOT, 'target/idl/inference_marketplace.json'),
      ...process.env,
    },
  });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

async function main() {
  const { values } = parseArgs({
    options: {
      step: { type: 'string' },
      image: { type: 'string' },
      'cvm-version': { type: 'string' },
      'billing-host': { type: 'string' },
      'chain-genesis': { type: 'string', default: DEFAULT_CHAIN_GENESIS },
      'program-id': { type: 'string', default: DEFAULT_PROGRAM_ID },
      provider: { type: 'string' },
      endpoint: { type: 'string' },
      model: { type: 'string', default: 'sentiment-test' },
      'config-repo': { type: 'string' },
      'release-digest': { type: 'string' },
      'trusted-release-digest': { type: 'string' },
      'input-price': { type: 'string', default: '290000' },
      'output-price': { type: 'string', default: '990000' },
      'minimum-charge': { type: 'string', default: '200' },
      manifest: { type: 'string' },
      wallet: { type: 'string' },
      out: { type: 'string' },
      send: { type: 'boolean', default: false },
    },
  });

  const step = requireArg(values, 'step');

  if (step === 'verify-image') {
    const parsed = validateImageRef(requireArg(values, 'image'));
    process.stdout.write(JSON.stringify({ ok: true, ...parsed }, null, 2) + '\n');
    return;
  }

  if (step === 'render-config') {
    const image = requireArg(values, 'image');
    validateImageRef(image);
    const cvmVersion = validateSafeTemplateParam(
      'cvm-version',
      requireArg(values, 'cvm-version'),
      /^[a-z0-9][a-z0-9._+-]{0,63}$/i,
      'alphanumeric/semver tag without quotes or YAML control characters',
    );
    const billingHost = validateSafeTemplateParam(
      'billing-host',
      requireArg(values, 'billing-host'),
      /^[a-z0-9.-]+$/i,
      'hostname',
    );
    const chainGenesis = validateSafeTemplateParam(
      'chain-genesis',
      values['chain-genesis'],
      /^[1-9A-HJ-NP-Za-km-z]{32,44}$/,
      'base58 hash',
    );
    const programId = validateSafeTemplateParam(
      'program-id',
      values['program-id'],
      /^[1-9A-HJ-NP-Za-km-z]{32,44}$/,
      'base58 program ID',
    );
    const template = await readFile(TEMPLATE_PATH, 'utf8');
    const rendered = template
      .replace('${TINFOIL_CVM_VERSION}', () => cvmVersion)
      .replaceAll('${ROUTER_BILLING_HOST}', () => billingHost)
      .replace('${ZDR_IMAGE_REF}', () => image)
      .replace('${ROUTER_CHAIN_GENESIS:-EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG}', () => chainGenesis)
      .replace('${ROUTER_PROGRAM_ID:-6LzEzeDg9e3ZXAYQSYUSnfNrKwQ2B1hWwjo822jrfcDP}', () => programId);
    if (values.out) {
      await writeFile(values.out, rendered, 'utf8');
      process.stdout.write(JSON.stringify({ wrote: values.out }, null, 2) + '\n');
    } else {
      process.stdout.write(rendered);
    }
    return;
  }

  if (step === 'render-manifest') {
    const releaseDigest = requireArg(values, 'release-digest').replace(/^sha256:/i, '').toLowerCase();
    const raw = {
      version: 3,
      provider: requireArg(values, 'provider'),
      endpoint: requireArg(values, 'endpoint'),
      model: values.model,
      prices: {
        input: values['input-price'],
        output: values['output-price'],
        cacheRead: '0',
        cacheWrite: '0',
      },
      minimumCharge: values['minimum-charge'],
      privacy: {
        tier: 'attested-e2ee',
        backend: 'tinfoil',
        configRepo: requireArg(values, 'config-repo'),
        releaseDigest,
      },
    };
    const manifest = decodeManifest(raw);
    const manifestHash = hashManifest(manifest).toString('hex');
    const payload = JSON.stringify(manifest, null, 2) + '\n';
    if (values.out) {
      await writeFile(values.out, payload, 'utf8');
      process.stdout.write(JSON.stringify({ wrote: values.out, manifestHash }, null, 2) + '\n');
    } else {
      process.stdout.write(JSON.stringify({ manifest, manifestHash }, null, 2) + '\n');
    }
    return;
  }

  if (step === 'register') {
    const args = ['register', '--manifest', requireArg(values, 'manifest'), '--wallet', requireArg(values, 'wallet')];
    if (values.send) args.push('--send');
    runMarket(args);
    return;
  }

  if (step === 'probe') {
    runMarket(['probe', '--manifest', requireArg(values, 'manifest')]);
    return;
  }

  if (step === 'attest') {
    const args = [
      'attest',
      '--manifest', requireArg(values, 'manifest'),
      '--trusted-release-digest', requireArg(values, 'trusted-release-digest').replace(/^sha256:/i, '').toLowerCase(),
      '--wallet', requireArg(values, 'wallet'),
    ];
    if (values.send) args.push('--send');
    runMarket(args);
    return;
  }

  throw new Error(`Unknown --step ${step}`);
}

main().catch((err) => {
  process.stderr.write(`${err?.message ?? err}\n`);
  process.exit(1);
});
