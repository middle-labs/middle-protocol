//! Pure 256-bit SHA-256 WOTS+ / XMSS Merkle-tree post-quantum governance guard.
//!
//! Parameters (RFC 8391 / XMSS-SHA2_10_256 style, 100% pure SHA-256):
//! - Winternitz base `w = 16` (4-bit nibbles, 15 hash steps max per chain)
//! - `LEN1 = 64` message nibbles (32-byte SHA-256 action hash)
//! - `LEN2 = 3` big-endian checksum nibbles (`max checksum = 64 * 15 = 960 < 4096`)
//! - `WOTS_LEN = 67` chains × 32 bytes = `2,144` bytes signature
//! - `MAX_TREE_HEIGHT = 10` (`1,024` one-time keys tracked in a 128-byte anti-replay bitmap)
//! - Every hash is domain-separated with `(prefix, pub_seed, leaf_index, ...)` to prevent
//!   multi-target and cross-epoch precomputation attacks.
//!
//! Designed for zero large stack allocations on Solana SBF (< 512 bytes stack frame).

use anchor_lang::hash::sha256;

pub const PQ_GUARD_VERSION: u8 = 1;
pub const WOTS_W: usize = 16;
pub const WOTS_MAX_STEP: u8 = 15;
pub const WOTS_LEN1: usize = 64;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 67
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * 32; // 2,144
pub const PQ_MAX_TREE_HEIGHT: u8 = 10;
pub const PQ_BITMAP_BYTES: usize = 128; // 1,024 bits = 2^10 leaves
pub const PQ_APPROVAL_TTL_SECONDS: i64 = 3_600; // 1 hour execution window

pub const PQ_PROOF_MAGIC: [u8; 8] = *b"PQBUF_V1";
pub const PQ_PROOF_HEADER_LEN: usize = 8 + 32 + 32 + 2 + 2 + 2; // 78 bytes
pub const PQ_MAX_CHUNK_BYTES: usize = 900;

/// Governance action domain discriminators committed inside `pq_action_hash`.
pub const ACTION_SET_FEE: u8 = 1;
pub const ACTION_SET_VERIFIER: u8 = 2;
pub const ACTION_SET_CURATOR: u8 = 3;
pub const ACTION_SET_GUARDIAN: u8 = 4;
pub const ACTION_PROPOSE_TREASURY: u8 = 5;
pub const ACTION_APPLY_TREASURY: u8 = 6;
pub const ACTION_PROPOSE_ADMIN: u8 = 7;
pub const ACTION_ACCEPT_ADMIN: u8 = 8;
pub const ACTION_SET_CIRCUIT_BREAKER: u8 = 9;
pub const ACTION_ROTATE_PQ_ROOT: u8 = 10;
pub const ACTION_SET_PAUSED: u8 = 11;
pub const ACTION_REGISTER_MINT: u8 = 12;
pub const ACTION_SET_MINT_ENABLED: u8 = 13;

pub const fn is_valid_tree_height(tree_height: u8) -> bool {
    tree_height >= 1 && tree_height <= PQ_MAX_TREE_HEIGHT
}

pub const fn max_leaves(tree_height: u8) -> u16 {
    if !is_valid_tree_height(tree_height) {
        return 0;
    }
    1u16 << tree_height
}

pub const fn expected_proof_len(tree_height: u8) -> Option<u16> {
    if !is_valid_tree_height(tree_height) {
        return None;
    }
    Some((WOTS_SIG_BYTES + (tree_height as usize) * 32) as u16)
}

/// Checks whether `leaf_index` has already been consumed in `used_bitmap`.
/// Returns `None` if `tree_height` or `leaf_index` is out of bounds.
pub const fn is_leaf_used(
    used_bitmap: &[u8; PQ_BITMAP_BYTES],
    leaf_index: u16,
    tree_height: u8,
) -> Option<bool> {
    if !is_valid_tree_height(tree_height) {
        return None;
    }
    let limit = 1u16 << tree_height;
    if leaf_index >= limit {
        return None;
    }
    let byte_idx = (leaf_index / 8) as usize;
    let bit_mask = 1u8 << (leaf_index % 8);
    Some((used_bitmap[byte_idx] & bit_mask) != 0)
}

/// Marks `leaf_index` as spent in `used_bitmap`.
/// Returns `false` if out-of-bounds or already spent (anti-replay).
pub fn mark_leaf_used(
    used_bitmap: &mut [u8; PQ_BITMAP_BYTES],
    leaf_index: u16,
    tree_height: u8,
) -> bool {
    match is_leaf_used(used_bitmap, leaf_index, tree_height) {
        Some(false) => {
            let byte_idx = (leaf_index / 8) as usize;
            let bit_mask = 1u8 << (leaf_index % 8);
            used_bitmap[byte_idx] |= bit_mask;
            true
        }
        _ => false,
    }
}

/// Pure rule checking whether an active PQ approval matches `expected_hash` and is unexpired.
pub const fn is_approval_valid(
    enabled: bool,
    approved_hash: &[u8; 32],
    approved_expires_at: i64,
    expected_hash: &[u8; 32],
    now: i64,
) -> bool {
    if !enabled {
        return false;
    }
    if approved_expires_at <= 0 || now > approved_expires_at {
        return false;
    }
    let mut non_zero = 0u8;
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        non_zero |= approved_hash[i];
        diff |= approved_hash[i] ^ expected_hash[i];
        i += 1;
    }
    non_zero != 0 && diff == 0
}

/// Computes the 64 message nibbles + 3 big-endian WOTS+ checksum nibbles (`w = 16`).
pub fn wots_digits(msg_hash: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut checksum: u16 = 0;
    for i in 0..32 {
        let hi = msg_hash[i] >> 4;
        let lo = msg_hash[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += u16::from(WOTS_MAX_STEP - hi) + u16::from(WOTS_MAX_STEP - lo);
    }
    // Max checksum is 64 * 15 = 960 (< 4096 = 16^3), encoded big-endian into 3 nibbles.
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

/// Computes the canonical domain-separated governance action hash bound to cluster genesis hash,
/// program ID, action discriminator, monotonic `action_nonce`, and serialized action parameters.
pub fn pq_action_hash(
    chain_genesis: &[u8; 32],
    program_id: &[u8; 32],
    action_kind: u8,
    action_nonce: u64,
    payload_parts: &[&[u8]],
) -> [u8; 32] {
    let mut buf = [0u8; 192];
    let mut pos = 0usize;
    buf[pos..pos + 11].copy_from_slice(b"PQG_ACT_V2\0");
    pos += 11;
    buf[pos..pos + 32].copy_from_slice(chain_genesis);
    pos += 32;
    buf[pos..pos + 32].copy_from_slice(program_id);
    pos += 32;
    buf[pos] = action_kind;
    pos += 1;
    buf[pos..pos + 8].copy_from_slice(&action_nonce.to_le_bytes());
    pos += 8;
    for part in payload_parts {
        let end = pos + part.len();
        if end <= buf.len() {
            buf[pos..end].copy_from_slice(part);
            pos = end;
        }
    }
    sha256(&buf[..pos])
}

#[inline(never)]
fn hash_chain_step(
    pub_seed: &[u8; 32],
    leaf_le: &[u8; 4],
    chain_idx: u8,
    step_idx: u8,
    node: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 77];
    buf[0..7].copy_from_slice(b"PQG_CH\0");
    buf[7..39].copy_from_slice(pub_seed);
    buf[39..43].copy_from_slice(leaf_le);
    buf[43] = chain_idx;
    buf[44] = step_idx;
    buf[45..77].copy_from_slice(node);
    sha256(&buf)
}

#[inline(never)]
fn fold_leaf_endpoint(
    pub_seed: &[u8; 32],
    leaf_le: &[u8; 4],
    chain_idx: u8,
    acc: &[u8; 32],
    endpoint: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 108];
    buf[0..7].copy_from_slice(b"PQG_LF\0");
    buf[7..39].copy_from_slice(pub_seed);
    buf[39..43].copy_from_slice(leaf_le);
    buf[43] = chain_idx;
    buf[44..76].copy_from_slice(acc);
    buf[76..108].copy_from_slice(endpoint);
    sha256(&buf)
}

#[inline(never)]
fn hash_merkle_node(
    pub_seed: &[u8; 32],
    level: u8,
    node_idx: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 108];
    buf[0..7].copy_from_slice(b"PQG_ND\0");
    buf[7..39].copy_from_slice(pub_seed);
    buf[39] = level;
    buf[40..44].copy_from_slice(&node_idx.to_le_bytes());
    buf[44..76].copy_from_slice(left);
    buf[76..108].copy_from_slice(right);
    sha256(&buf)
}

/// Verifies a full 256-bit SHA-256 WOTS+ signature + SHA-256 Merkle authentication path
/// directly from a borrowed proof byte slice (`wots_sig[2144] || merkle_path[height*32]`)
/// with O(1) tiny stack usage.
#[inline(never)]
pub fn verify_wots_merkle_proof(
    pub_seed: &[u8; 32],
    expected_root: &[u8; 32],
    tree_height: u8,
    leaf_index: u16,
    action_hash: &[u8; 32],
    proof_bytes: &[u8],
) -> bool {
    let Some(req_len) = expected_proof_len(tree_height) else {
        return false;
    };
    if proof_bytes.len() != req_len as usize {
        return false;
    }
    if leaf_index >= max_leaves(tree_height) {
        return false;
    }

    let digits = wots_digits(action_hash);
    let leaf_le = u32::from(leaf_index).to_le_bytes();
    let mut leaf_acc = [0u8; 32];
    let mut node = [0u8; 32];

    for (chain_idx, &digit) in digits.iter().enumerate() {
        let start = chain_idx * 32;
        node.copy_from_slice(&proof_bytes[start..start + 32]);
        let mut step = digit;
        while step < WOTS_MAX_STEP {
            node = hash_chain_step(pub_seed, &leaf_le, chain_idx as u8, step, &node);
            step += 1;
        }
        leaf_acc = fold_leaf_endpoint(pub_seed, &leaf_le, chain_idx as u8, &leaf_acc, &node);
    }

    // Climb the SHA-256 Merkle tree from `leaf_acc` using the authentication path.
    let mut cur = leaf_acc;
    let mut idx = u32::from(leaf_index);
    let mut sibling = [0u8; 32];
    for level in 0..tree_height {
        let offset = WOTS_SIG_BYTES + (level as usize) * 32;
        sibling.copy_from_slice(&proof_bytes[offset..offset + 32]);
        let parent_idx = idx >> 1;
        cur = if (idx & 1) == 0 {
            hash_merkle_node(pub_seed, level, parent_idx, &cur, &sibling)
        } else {
            hash_merkle_node(pub_seed, level, parent_idx, &sibling, &cur)
        };
        idx = parent_idx;
    }

    cur == *expected_root
}

/// Test/off-chain deterministic XMSS-SHA2_H_256 helper matching the exact on-chain verifier.
#[cfg(any(test, feature = "test-pq"))]
pub mod signer_helpers {
    use super::*;

    fn derive_chain_secret(master_seed: &[u8; 32], leaf_index: u16, chain_idx: u8) -> [u8; 32] {
        let mut buf = [0u8; 44];
        buf[0..7].copy_from_slice(b"PQG_SK\0");
        buf[7..39].copy_from_slice(master_seed);
        buf[39..43].copy_from_slice(&u32::from(leaf_index).to_le_bytes());
        buf[43] = chain_idx;
        sha256(&buf)
    }

    pub fn compute_leaf_pubkey_hash(
        master_seed: &[u8; 32],
        pub_seed: &[u8; 32],
        leaf_index: u16,
    ) -> [u8; 32] {
        let leaf_le = u32::from(leaf_index).to_le_bytes();
        let mut leaf_acc = [0u8; 32];
        for chain_idx in 0..WOTS_LEN {
            let mut node = derive_chain_secret(master_seed, leaf_index, chain_idx as u8);
            for step in 0..WOTS_MAX_STEP {
                node = hash_chain_step(pub_seed, &leaf_le, chain_idx as u8, step, &node);
            }
            leaf_acc = fold_leaf_endpoint(pub_seed, &leaf_le, chain_idx as u8, &leaf_acc, &node);
        }
        leaf_acc
    }

    pub fn build_merkle_tree(
        master_seed: &[u8; 32],
        pub_seed: &[u8; 32],
        tree_height: u8,
    ) -> Vec<Vec<[u8; 32]>> {
        let count = max_leaves(tree_height) as usize;
        let mut levels: Vec<Vec<[u8; 32]>> = Vec::with_capacity(tree_height as usize + 1);
        let leaves: Vec<[u8; 32]> = (0..count)
            .map(|i| compute_leaf_pubkey_hash(master_seed, pub_seed, i as u16))
            .collect();
        levels.push(leaves);
        for level in 0..tree_height {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for parent_idx in 0..(prev.len() / 2) {
                next.push(hash_merkle_node(
                    pub_seed,
                    level,
                    parent_idx as u32,
                    &prev[2 * parent_idx],
                    &prev[2 * parent_idx + 1],
                ));
            }
            levels.push(next);
        }
        levels
    }

    pub fn sign_action(
        master_seed: &[u8; 32],
        pub_seed: &[u8; 32],
        tree: &[Vec<[u8; 32]>],
        leaf_index: u16,
        action_hash: &[u8; 32],
    ) -> Vec<u8> {
        let tree_height = (tree.len() - 1) as u8;
        let digits = wots_digits(action_hash);
        let leaf_le = u32::from(leaf_index).to_le_bytes();
        let mut proof = Vec::with_capacity(expected_proof_len(tree_height).unwrap() as usize);
        for (chain_idx, &digit) in digits.iter().enumerate() {
            let mut node = derive_chain_secret(master_seed, leaf_index, chain_idx as u8);
            for step in 0..digit {
                node = hash_chain_step(pub_seed, &leaf_le, chain_idx as u8, step, &node);
            }
            proof.extend_from_slice(&node);
        }
        let mut idx = leaf_index as usize;
        for level_nodes in tree.iter().take(tree_height as usize) {
            let sibling_idx = idx ^ 1;
            proof.extend_from_slice(&level_nodes[sibling_idx]);
            idx >>= 1;
        }
        proof
    }
}

#[cfg(test)]
mod tests {
    use super::signer_helpers::*;
    use super::*;

    #[test]
    fn wots_merkle_proof_round_trip_and_tamper_rejection() {
        let master_seed = [0x42u8; 32];
        let pub_seed = [0x99u8; 32];
        let height = 3u8; // 8 leaves for fast unit test
        let tree = build_merkle_tree(&master_seed, &pub_seed, height);
        let root = tree[height as usize][0];

        let chain_genesis = [0x77u8; 32];
        let program_id = [0x11u8; 32];
        let action_hash = pq_action_hash(
            &chain_genesis,
            &program_id,
            ACTION_SET_FEE,
            1,
            &[&300u16.to_le_bytes()],
        );
        let proof = sign_action(&master_seed, &pub_seed, &tree, 5, &action_hash);

        // Pinned cross-language golden vector matching `offchain/pq-guard.test.mjs`.
        assert_eq!(
            root,
            [
                0xe4, 0xa8, 0xe1, 0x83, 0xa4, 0x82, 0x1b, 0x1d, 0x3b, 0x99, 0x02, 0x14, 0x62, 0x5d,
                0x71, 0x2f, 0x2a, 0x6f, 0xbc, 0xcd, 0x8c, 0xf2, 0x65, 0x51, 0x7b, 0xe7, 0xce, 0x12,
                0x25, 0x12, 0x69, 0x67,
            ]
        );
        assert_eq!(
            action_hash,
            [
                0xe4, 0xcd, 0x8a, 0x16, 0x7f, 0x7d, 0x8e, 0x07, 0x9b, 0xfe, 0x85, 0x04, 0x29, 0x32,
                0x99, 0x9e, 0xee, 0xfa, 0xda, 0x29, 0x17, 0x35, 0xf1, 0xed, 0xbe, 0x2c, 0x84, 0xba,
                0xbb, 0x1b, 0x0d, 0x5a,
            ]
        );
        assert_eq!(
            sha256(&proof),
            [
                0xe9, 0x91, 0x54, 0x03, 0x63, 0x69, 0x9d, 0x1b, 0x50, 0x85, 0x36, 0xa9, 0xba, 0x62,
                0x5e, 0x56, 0x80, 0x59, 0x46, 0x29, 0x2e, 0x70, 0x5b, 0xdb, 0x0a, 0x52, 0xef, 0xdc,
                0xe9, 0xd6, 0x4c, 0xed,
            ]
        );

        assert!(verify_wots_merkle_proof(
            &pub_seed,
            &root,
            height,
            5,
            &action_hash,
            &proof
        ));

        // 1-bit tamper in signature fails closed.
        let mut tampered = proof.clone();
        tampered[100] ^= 0x01;
        assert!(!verify_wots_merkle_proof(
            &pub_seed,
            &root,
            height,
            5,
            &action_hash,
            &tampered
        ));

        // Wrong action hash or wrong cluster genesis fails closed.
        let other_action = pq_action_hash(
            &chain_genesis,
            &program_id,
            ACTION_SET_FEE,
            1,
            &[&500u16.to_le_bytes()],
        );
        assert!(!verify_wots_merkle_proof(
            &pub_seed,
            &root,
            height,
            5,
            &other_action,
            &proof
        ));
        let other_cluster = pq_action_hash(
            &[0x88u8; 32],
            &program_id,
            ACTION_SET_FEE,
            1,
            &[&300u16.to_le_bytes()],
        );
        assert!(!verify_wots_merkle_proof(
            &pub_seed,
            &root,
            height,
            5,
            &other_cluster,
            &proof
        ));

        // Wrong leaf index fails closed.
        assert!(!verify_wots_merkle_proof(
            &pub_seed,
            &root,
            height,
            4,
            &action_hash,
            &proof
        ));

        // Bitmap anti-replay prevents reuse of leaf 5.
        let mut bitmap = [0u8; PQ_BITMAP_BYTES];
        assert!(mark_leaf_used(&mut bitmap, 5, height));
        assert!(!mark_leaf_used(&mut bitmap, 5, height));
        assert!(!mark_leaf_used(&mut bitmap, 8, height)); // out of bounds for height 3
    }
}
