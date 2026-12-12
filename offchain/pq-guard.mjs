#!/usr/bin/env node
/**
 * Offline 256-bit SHA-256 WOTS+ / XMSS Merkle-tree signer & CLI for `PqGuard`.
 *
 * Byte-for-byte compatible with `programs/inference_marketplace/src/pq_guard.rs`:
 *   - Winternitz base w = 16, LEN1 = 64, LEN2 = 3, WOTS_LEN = 67 (2,144B sig)
 *   - Height 1..=10 Merkle tree (up to 1,024 one-time governance approvals)
 *   - Pure Node.js `node:crypto` SHA-256 (zero external npm dependencies)
 *   - Air-gapped keygen (`keygen`), deterministic signing (`sign`), and local verification
 */

import { createHash, randomBytes } from "node:crypto";
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

export const WOTS_MAX_STEP = 15;
export const WOTS_LEN1 = 64;
export const WOTS_LEN2 = 3;
export const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2; // 67
export const WOTS_SIG_BYTES = WOTS_LEN * 32; // 2,144
export const PQ_MAX_TREE_HEIGHT = 10;
export const PQ_MAX_CHUNK_BYTES = 900;

export const ACTIONS = Object.freeze({
  SET_FEE: 1,
  SET_VERIFIER: 2,
  SET_CURATOR: 3,
  SET_GUARDIAN: 4,
  PROPOSE_TREASURY: 5,
  APPLY_TREASURY: 6,
  PROPOSE_ADMIN: 7,
  ACCEPT_ADMIN: 8,
  SET_CIRCUIT_BREAKER: 9,
  ROTATE_PQ_ROOT: 10,
  SET_PAUSED: 11,
  REGISTER_MINT: 12,
  SET_MINT_ENABLED: 13,
});

const PREFIX_ACT = Buffer.from("PQG_ACT_V2\0", "ascii");
const PREFIX_SK = Buffer.from("PQG_SK\0", "ascii");
const PREFIX_CH = Buffer.from("PQG_CH\0", "ascii");
const PREFIX_LF = Buffer.from("PQG_LF\0", "ascii");
const PREFIX_ND = Buffer.from("PQG_ND\0", "ascii");

function sha256(buf) {
  return createHash("sha256").update(buf).digest();
}

function u32le(n) {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

function u64le(n) {
  const b = Buffer.allocUnsafe(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

function assertBytes(buf, len, name) {
  if (!Buffer.isBuffer(buf) || buf.length !== len) {
    throw new Error(`${name} must be a ${len}-byte Buffer`);
  }
}

export function isValidTreeHeight(h) {
  return Number.isInteger(h) && h >= 1 && h <= PQ_MAX_TREE_HEIGHT;
}

export function expectedProofLen(treeHeight) {
  if (!isValidTreeHeight(treeHeight)) {
    throw new Error(`invalid treeHeight ${treeHeight} (expected 1..=${PQ_MAX_TREE_HEIGHT})`);
  }
  return WOTS_SIG_BYTES + treeHeight * 32;
}

/**
 * Computes the 64 message nibbles + 3 big-endian WOTS+ checksum nibbles (`w = 16`).
 * @param {Buffer} msgHash 32-byte action hash
 * @returns {Uint8Array} 67 nibbles in [0..15]
 */
export function wotsDigits(msgHash) {
  assertBytes(msgHash, 32, "msgHash");
  const digits = new Uint8Array(WOTS_LEN);
  let checksum = 0;
  for (let i = 0; i < 32; i++) {
    const hi = msgHash[i] >> 4;
    const lo = msgHash[i] & 0x0f;
    digits[2 * i] = hi;
    digits[2 * i + 1] = lo;
    checksum += (WOTS_MAX_STEP - hi) + (WOTS_MAX_STEP - lo);
  }
  digits[64] = (checksum >> 8) & 0x0f;
  digits[65] = (checksum >> 4) & 0x0f;
  digits[66] = checksum & 0x0f;
  return digits;
}

/**
 * Computes the canonical domain-separated governance action hash bound to cluster genesis hash.
 * @param {Buffer} chainGenesis 32-byte Solana cluster genesis hash
 * @param {Buffer} programId 32-byte Solana program ID
 * @param {number} actionKind ACTIONS.* discriminator (u8)
 * @param {bigint|number} actionNonce monotonic PqGuard.action_nonce (u64)
 * @param {Buffer[]} payloadParts serialized action parameter slices
 * @returns {Buffer} 32-byte SHA-256 digest
 */
export function pqActionHash(chainGenesis, programId, actionKind, actionNonce, payloadParts = []) {
  assertBytes(chainGenesis, 32, "chainGenesis");
  assertBytes(programId, 32, "programId");
  const header = Buffer.concat([
    PREFIX_ACT,
    chainGenesis,
    programId,
    Buffer.from([actionKind & 0xff]),
    u64le(actionNonce),
    ...payloadParts,
  ]);
  return sha256(header);
}

function deriveChainSecret(masterSeed, leafIndex, chainIdx) {
  const buf = Buffer.allocUnsafe(44);
  PREFIX_SK.copy(buf, 0);
  masterSeed.copy(buf, 7);
  buf.writeUInt32LE(leafIndex >>> 0, 39);
  buf[43] = chainIdx & 0xff;
  return sha256(buf);
}

function hashChainStep(pubSeed, leafLe, chainIdx, stepIdx, node) {
  const buf = Buffer.allocUnsafe(77);
  PREFIX_CH.copy(buf, 0);
  pubSeed.copy(buf, 7);
  leafLe.copy(buf, 39);
  buf[43] = chainIdx & 0xff;
  buf[44] = stepIdx & 0xff;
  node.copy(buf, 45);
  return sha256(buf);
}

function foldLeafEndpoint(pubSeed, leafLe, chainIdx, acc, endpoint) {
  const buf = Buffer.allocUnsafe(108);
  PREFIX_LF.copy(buf, 0);
  pubSeed.copy(buf, 7);
  leafLe.copy(buf, 39);
  buf[43] = chainIdx & 0xff;
  acc.copy(buf, 44);
  endpoint.copy(buf, 76);
  return sha256(buf);
}

function hashMerkleNode(pubSeed, level, nodeIdx, left, right) {
  const buf = Buffer.allocUnsafe(108);
  PREFIX_ND.copy(buf, 0);
  pubSeed.copy(buf, 7);
  buf[39] = level & 0xff;
  buf.writeUInt32LE(nodeIdx >>> 0, 40);
  left.copy(buf, 44);
  right.copy(buf, 76);
  return sha256(buf);
}

export function computeLeafPubkeyHash(masterSeed, pubSeed, leafIndex) {
  assertBytes(masterSeed, 32, "masterSeed");
  assertBytes(pubSeed, 32, "pubSeed");
  const leafLe = u32le(leafIndex);
  let leafAcc = Buffer.alloc(32, 0);
  for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++) {
    let node = deriveChainSecret(masterSeed, leafIndex, chainIdx);
    for (let step = 0; step < WOTS_MAX_STEP; step++) {
      node = hashChainStep(pubSeed, leafLe, chainIdx, step, node);
    }
    leafAcc = foldLeafEndpoint(pubSeed, leafLe, chainIdx, leafAcc, node);
  }
  return leafAcc;
}

/**
 * Builds the complete XMSS SHA-256 Merkle tree for `2^treeHeight` one-time WOTS+ keys.
 */
export function buildMerkleTree(masterSeed, pubSeed, treeHeight) {
  assertBytes(masterSeed, 32, "masterSeed");
  assertBytes(pubSeed, 32, "pubSeed");
  if (!isValidTreeHeight(treeHeight)) {
    throw new Error(`invalid treeHeight ${treeHeight}`);
  }
  const leafCount = 1 << treeHeight;
  const leaves = new Array(leafCount);
  for (let i = 0; i < leafCount; i++) {
    leaves[i] = computeLeafPubkeyHash(masterSeed, pubSeed, i);
  }
  const levels = [leaves];
  for (let level = 0; level < treeHeight; level++) {
    const prev = levels[level];
    const next = new Array(prev.length >> 1);
    for (let p = 0; p < next.length; p++) {
      next[p] = hashMerkleNode(pubSeed, level, p, prev[2 * p], prev[2 * p + 1]);
    }
    levels.push(next);
  }
  return {
    treeHeight,
    merkleRoot: levels[treeHeight][0],
    levels,
  };
}

/**
 * Signs an `actionHash` using one-time leaf `leafIndex` and returns the full proof buffer
 * (`wots_sig[2144] || merkle_path[treeHeight * 32]`) plus <=900-byte upload chunks.
 */
export function signAction(masterSeed, pubSeed, tree, leafIndex, actionHash) {
  assertBytes(masterSeed, 32, "masterSeed");
  assertBytes(pubSeed, 32, "pubSeed");
  assertBytes(actionHash, 32, "actionHash");
  const { treeHeight, levels } = tree;
  const maxLeaves = 1 << treeHeight;
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= maxLeaves) {
    throw new Error(`leafIndex ${leafIndex} out of bounds for height ${treeHeight}`);
  }
  const digits = wotsDigits(actionHash);
  const leafLe = u32le(leafIndex);
  const proof = Buffer.allocUnsafe(expectedProofLen(treeHeight));
  for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++) {
    let node = deriveChainSecret(masterSeed, leafIndex, chainIdx);
    const targetStep = digits[chainIdx];
    for (let step = 0; step < targetStep; step++) {
      node = hashChainStep(pubSeed, leafLe, chainIdx, step, node);
    }
    node.copy(proof, chainIdx * 32);
  }
  let idx = leafIndex;
  for (let level = 0; level < treeHeight; level++) {
    const sibling = levels[level][idx ^ 1];
    sibling.copy(proof, WOTS_SIG_BYTES + level * 32);
    idx >>= 1;
  }
  return proof;
}

/**
 * Splits a proof buffer into sequential `append_pq_proof_chunk` payloads (<= 900B each).
 */
export function chunkProof(proof) {
  const chunks = [];
  for (let offset = 0; offset < proof.length; offset += PQ_MAX_CHUNK_BYTES) {
    chunks.push({
      offset,
      data: proof.subarray(offset, Math.min(offset + PQ_MAX_CHUNK_BYTES, proof.length)),
    });
  }
  return chunks;
}

/**
 * Pure JavaScript verifier mirroring on-chain `verify_wots_merkle_proof`.
 */
export function verifyWotsMerkleProof(
  pubSeed,
  expectedRoot,
  treeHeight,
  leafIndex,
  actionHash,
  proof,
) {
  assertBytes(pubSeed, 32, "pubSeed");
  assertBytes(expectedRoot, 32, "expectedRoot");
  assertBytes(actionHash, 32, "actionHash");
  if (!isValidTreeHeight(treeHeight)) return false;
  if (!Buffer.isBuffer(proof) || proof.length !== expectedProofLen(treeHeight)) return false;
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= (1 << treeHeight)) return false;

  const digits = wotsDigits(actionHash);
  const leafLe = u32le(leafIndex);
  let leafAcc = Buffer.alloc(32, 0);
  for (let chainIdx = 0; chainIdx < WOTS_LEN; chainIdx++) {
    let node = proof.subarray(chainIdx * 32, (chainIdx + 1) * 32);
    for (let step = digits[chainIdx]; step < WOTS_MAX_STEP; step++) {
      node = hashChainStep(pubSeed, leafLe, chainIdx, step, node);
    }
    leafAcc = foldLeafEndpoint(pubSeed, leafLe, chainIdx, leafAcc, node);
  }

  let cur = leafAcc;
  let idx = leafIndex;
  for (let level = 0; level < treeHeight; level++) {
    const off = WOTS_SIG_BYTES + level * 32;
    const sibling = proof.subarray(off, off + 32);
    const parentIdx = idx >> 1;
    cur =
      (idx & 1) === 0
        ? hashMerkleNode(pubSeed, level, parentIdx, cur, sibling)
        : hashMerkleNode(pubSeed, level, parentIdx, sibling, cur);
    idx = parentIdx;
  }
  return cur.equals(expectedRoot);
}

/**
 * Generates a fresh XMSS keyfile JSON structure (for offline air-gapped storage).
 */
export function generateKeypair(treeHeight = 10) {
  const masterSeed = randomBytes(32);
  const pubSeed = randomBytes(32);
  const tree = buildMerkleTree(masterSeed, pubSeed, treeHeight);
  return {
    version: 1,
    algorithm: "XMSS-SHA2-256-W16-PQGUARD",
    treeHeight,
    nextLeafIndex: 0,
    maxLeaves: 1 << treeHeight,
    masterSeedHex: masterSeed.toString("hex"),
    pubSeedHex: pubSeed.toString("hex"),
    merkleRootHex: tree.merkleRoot.toString("hex"),
  };
}

// A crash can burn a leaf. Never release a proof until the new high-water mark is durable.
function signOnce(path, hash, leaf) {
  if (!/^[a-fA-F0-9]{64}$/.test(hash)) throw new Error("Expected a 32-byte action hash");
  const lock = path + ".lock";
  mkdirSync(lock, { mode: 0o700 });
  try {
    const meta = lstatSync(path);
    if (!meta.isFile() || meta.nlink !== 1 || (meta.mode & 0o077)) {
      throw new Error("Expected a private, single-link key file with mode 0600");
    }
    let key;
    try {
      key = JSON.parse(readFileSync(path, "utf8"));
    } catch {
      throw new Error("Cannot read PQ guard key state");
    }
    if (key.version !== 1 || key.algorithm !== "XMSS-SHA2-256-W16-PQGUARD" ||
        !isValidTreeHeight(key.treeHeight) || key.maxLeaves !== 2 ** key.treeHeight ||
        !Number.isSafeInteger(key.nextLeafIndex) || key.nextLeafIndex < 0 ||
        ![key.masterSeedHex, key.pubSeedHex, key.merkleRootHex].every(v => typeof v === "string" && /^[a-f0-9]{64}$/.test(v))) {
      throw new Error("Invalid PQ guard key state");
    }
    const leafIndex = leaf === undefined ? key.nextLeafIndex : Number(leaf);
    if (!Number.isSafeInteger(leafIndex) || leafIndex < key.nextLeafIndex || leafIndex >= key.maxLeaves) {
      throw new Error("Leaf already reserved or outside the tree");
    }
    const masterSeed = Buffer.from(key.masterSeedHex, "hex");
    const pubSeed = Buffer.from(key.pubSeedHex, "hex");
    const tree = buildMerkleTree(masterSeed, pubSeed, key.treeHeight);
    if (tree.merkleRoot.toString("hex") !== key.merkleRootHex) throw new Error("PQ guard root mismatch");
    key.nextLeafIndex = leafIndex + 1;
    const next = path + ".next";
    writeFileSync(next, JSON.stringify(key, null, 2) + "\n", { mode: 0o600, flag: "wx", flush: true });
    renameSync(next, path);
    const dir = openSync(dirname(path), "r");
    try {
      fsyncSync(dir);
    } finally {
      closeSync(dir);
    }
    const proof = signAction(masterSeed, pubSeed, tree, leafIndex, Buffer.from(hash, "hex"));
    return {
      leafIndex, actionHashHex: hash.toLowerCase(), proofBytes: proof.length, proofHex: proof.toString("hex"),
      chunks: chunkProof(proof).map((c) => ({ offset: c.offset, hex: c.data.toString("hex") })),
    };
  } finally {
    rmdirSync(lock);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flags = {};
  for (let i = 0; i < rest.length; i += 2) {
    if (!rest[i + 1]) throw new Error("Missing option value");
    flags[rest[i].replace(/^--/, "")] = rest[i + 1];
  }
  if (cmd === "keygen" && flags.out) {
    const kp = generateKeypair(Number(flags.height ?? "10"));
    writeFileSync(flags.out, JSON.stringify(kp, null, 2) + "\n", { mode: 0o600, flag: "wx", flush: true });
    const { treeHeight, maxLeaves, pubSeedHex, merkleRootHex } = kp;
    console.log(JSON.stringify({ written: flags.out, treeHeight, maxLeaves, pubSeedHex, merkleRootHex }));
  } else if (cmd === "sign" && flags.key && flags["action-hash"]) {
    console.log(JSON.stringify(signOnce(flags.key, flags["action-hash"], flags.leaf)));
  } else {
    console.error("Usage: pq-guard.mjs keygen --out FILE [--height N] | sign --key FILE --action-hash HEX [--leaf N]");
    process.exitCode = 1;
  }
}
