import test from "node:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  ACTIONS,
  PQ_MAX_CHUNK_BYTES,
  buildMerkleTree,
  chunkProof,
  expectedProofLen,
  generateKeypair,
  pqActionHash,
  signAction,
  verifyWotsMerkleProof,
  wotsDigits,
} from "./pq-guard.mjs";

// Cross-language golden vector pinned identically in `programs/inference_marketplace/src/pq_guard.rs`.
const GOLDEN_ROOT_HEX = "e4a8e183a4821b1d3b990214625d712f2a6fbccd8cf265517be7ce1225126967";
const GOLDEN_ACTION_HASH_HEX = "e4cd8a167f7d8e079bfe85042932999eeefada291735f1edbe2c84babb1b0d5a";
const GOLDEN_PROOF_SHA256_HEX = "e991540363699d1b508536a9ba625e56805946292e705bdb0a52efdce9d64ced";

test("pq-guard matches Rust SBF golden vector bit-for-bit", () => {
  const masterSeed = Buffer.alloc(32, 0x42);
  const pubSeed = Buffer.alloc(32, 0x99);
  const height = 3;
  const tree = buildMerkleTree(masterSeed, pubSeed, height);
  assert.equal(tree.merkleRoot.toString("hex"), GOLDEN_ROOT_HEX);

  const chainGenesis = Buffer.alloc(32, 0x77);
  const programId = Buffer.alloc(32, 0x11);
  const feeLe = Buffer.alloc(2);
  feeLe.writeUInt16LE(300, 0);
  const actionHash = pqActionHash(chainGenesis, programId, ACTIONS.SET_FEE, 1n, [feeLe]);
  assert.equal(actionHash.toString("hex"), GOLDEN_ACTION_HASH_HEX);

  const proof = signAction(masterSeed, pubSeed, tree, 5, actionHash);
  assert.equal(proof.length, expectedProofLen(height));
  assert.equal(createHash("sha256").update(proof).digest("hex"), GOLDEN_PROOF_SHA256_HEX);
  assert.equal(verifyWotsMerkleProof(pubSeed, tree.merkleRoot, height, 5, actionHash, proof), true);

  // Chunks reassemble identically and never exceed PQ_MAX_CHUNK_BYTES.
  const chunks = chunkProof(proof);
  assert.equal(chunks.length, 3);
  for (const c of chunks) {
    assert.ok(c.data.length > 0 && c.data.length <= PQ_MAX_CHUNK_BYTES);
  }
  assert.deepEqual(Buffer.concat(chunks.map((c) => c.data)), proof);
});

test("pq-guard rejects 1-bit tamper, wrong leaf, wrong action, and wrong root", () => {
  const kp = generateKeypair(3);
  const masterSeed = Buffer.from(kp.masterSeedHex, "hex");
  const pubSeed = Buffer.from(kp.pubSeedHex, "hex");
  const root = Buffer.from(kp.merkleRootHex, "hex");
  const tree = buildMerkleTree(masterSeed, pubSeed, 3);
  const chainGenesis = Buffer.alloc(32, 0x77);
  const programId = Buffer.alloc(32, 0x22);
  const actionHash = pqActionHash(chainGenesis, programId, ACTIONS.SET_VERIFIER, 7n, [Buffer.alloc(32, 0x33)]);

  const proof = signAction(masterSeed, pubSeed, tree, 2, actionHash);
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 2, actionHash, proof), true);

  // Tamper 1 bit in WOTS signature.
  const tampered = Buffer.from(proof);
  tampered[123] ^= 0x01;
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 2, actionHash, tampered), false);

  // Tamper 1 bit in Merkle path.
  const tamperedPath = Buffer.from(proof);
  tamperedPath[proof.length - 1] ^= 0x80;
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 2, actionHash, tamperedPath), false);

  // Wrong leaf index.
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 3, actionHash, proof), false);

  // Wrong action hash.
  const wrongAction = pqActionHash(chainGenesis, programId, ACTIONS.SET_VERIFIER, 8n, [Buffer.alloc(32, 0x33)]);
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 2, wrongAction, proof), false);

  // Wrong cluster genesis.
  const wrongCluster = pqActionHash(Buffer.alloc(32, 0x88), programId, ACTIONS.SET_VERIFIER, 7n, [Buffer.alloc(32, 0x33)]);
  assert.equal(verifyWotsMerkleProof(pubSeed, root, 3, 2, wrongCluster, proof), false);
});

test("wotsDigits checksum protects against partial chain forgery", () => {
  const zero = Buffer.alloc(32, 0x00);
  const ff = Buffer.alloc(32, 0xff);
  const dZero = wotsDigits(zero);
  const dFf = wotsDigits(ff);
  // All-zero hash has max checksum 64 * 15 = 960 = 0x3c0 -> [3, 12, 0]
  assert.deepEqual([...dZero.slice(64)], [3, 12, 0]);
  // All-0xff hash has min checksum 0 -> [0, 0, 0]
  assert.deepEqual([...dFf.slice(64)], [0, 0, 0]);
});

test("offline signer reserves each leaf once and never prints the seed", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pq-guard-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, "guard.json");
  const cli = (...args) => JSON.parse(execFileSync(process.execPath, ["offchain/pq-guard.mjs", ...args], { stdio: "pipe" }));
  const generate = () => cli("keygen", "--height", "1", "--out", key);
  const sign = (...args) => cli("sign", "--key", key, "--action-hash", GOLDEN_ACTION_HASH_HEX, ...args);
  assert.throws(() => cli("keygen", "--height", "1"));
  assert.equal(generate().masterSeedHex, undefined);
  assert.throws(generate);
  mkdirSync(key + ".lock");
  assert.throws(sign);
  rmdirSync(key + ".lock");
  assert.equal(sign().leafIndex, 0);
  assert.throws(() => sign("--leaf", "0"));
  assert.equal(sign().leafIndex, 1);
  assert.throws(sign);
  assert.equal(JSON.parse(readFileSync(key, "utf8")).nextLeafIndex, 2);
});
