import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { open, writeFile } from 'node:fs/promises';
import { chainGenesisBytes, voucherMessage } from './marketplace.mjs';

const PUBLIC_BYTES = 2592;
const SIGNATURE_BYTES = 4627;

export function requirePqVouchers(env = process.env) {
  const value = env.ROUTER_REQUIRE_PQ_VOUCHERS?.trim().toLowerCase();
  if (!value || ['0', 'false', 'no'].includes(value)) return false;
  if (['1', 'true', 'yes'].includes(value)) return true;
  throw new Error('Invalid ROUTER_REQUIRE_PQ_VOUCHERS');
}

export async function generatePqKey(path) {
  const { privateKey } = generateKeyPairSync('ml-dsa-87');
  const pem = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }));
  try {
    await writeFile(path, pem, { mode: 0o600, flag: 'wx', flush: true });
  } finally {
    pem.fill(0);
  }
  return { pqSalt: randomBytes(32).toString('hex') };
}

export function pqChannelId(network, publicKey, salt) {
  if (publicKey.length !== PUBLIC_BYTES || typeof salt !== 'string' || !/^[a-f0-9]{64}$/.test(salt)) {
    throw new Error('Invalid ML-DSA-87 public key or channel salt');
  }
  return createHash('sha256').update('UNTETHERED_PQ_CHANNEL_V2\0')
    .update(chainGenesisBytes(network)).update(publicKey).update(Buffer.from(salt, 'hex')).digest();
}

export async function loadPqSigner(network, env = process.env) {
  const path = env.ROUTER_PQ_VOUCHER_KEY?.trim();
  const pqSalt = env.ROUTER_PQ_VOUCHER_SALT?.trim();
  if (!requirePqVouchers(env) && !path && !pqSalt) return undefined;
  if (!path || !pqSalt) throw new Error('Set both ROUTER_PQ_VOUCHER_KEY and ROUTER_PQ_VOUCHER_SALT');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let key;
  try {
    const meta = await file.stat();
    if (!meta.isFile() || meta.size > 16384 || (meta.mode & 0o077)) {
      throw new Error('Expected a private ML-DSA-87 key file with mode 0600');
    }
    const pem = await file.readFile();
    try {
      key = createPrivateKey(pem);
    } finally {
      pem.fill(0);
    }
  } finally {
    await file.close();
  }
  if (key.asymmetricKeyType !== 'ml-dsa-87') throw new Error('Expected an ML-DSA-87 private key');
  const raw = createPublicKey(key).export({ format: 'raw-public' });
  const channelId = pqChannelId(network, raw, pqSalt);
  return {
    channelId,
    bind(program, channel, state) {
      if (!channelId.equals(Buffer.from(state.channelId))) throw new Error('PQ key does not match channel');
      return {
        pqPublicKey: raw.toString('base64'), pqSalt,
        signIntent: (message) => sign(null, message, key).toString('base64'),
        signVoucher(cumulative) {
          if (cumulative <= state.settled || cumulative > state.deposit) throw new Error('Voucher exceeds channel funds');
          return sign(null, voucherMessage(network, program, channel, channelId, cumulative), key).toString('base64');
        },
      };
    },
  };
}

function decode(value, size) {
  if (typeof value !== 'string' || value.length !== 4 * Math.ceil(size / 3)) throw new Error('Invalid PQ field size');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== size || bytes.toString('base64') !== value) throw new Error('Invalid PQ encoding');
  return bytes;
}

// Legacy fixed-price requests carry the key and salt on the voucher itself.
export function verifyPqPayment(network, program, channel, state, voucher, required, intent, intentMessage) {
  const proof = intent ?? voucher;
  if (!required && [proof.pqPublicKey, proof.pqSalt, proof.pqSignature, voucher.pqSignature].every(v => v === undefined)) return false;
  const raw = decode(proof.pqPublicKey, PUBLIC_BYTES);
  const id = pqChannelId(network, raw, proof.pqSalt);
  if (!id.equals(Buffer.from(state.channelId))) throw new Error('PQ key does not match channel');
  const key = createPublicKey({ format: 'raw-public', asymmetricKeyType: 'ml-dsa-87', key: raw });
  if (intent && !verify(null, intentMessage, key, decode(intent.pqSignature, SIGNATURE_BYTES))) {
    throw new Error('Invalid ML-DSA-87 intent signature');
  }
  const message = voucherMessage(network, program, channel, id, BigInt(voucher.cumulativeUnits));
  if (!verify(null, message, key, decode(voucher.pqSignature, SIGNATURE_BYTES))) {
    throw new Error('Invalid ML-DSA-87 voucher signature');
  }
  return true;
}
