mod common;

use anchor_lang::{hash::sha256, prelude::Address, AccountDeserialize};
use common::{
    fails_with, ix, pda, read, send, signer, write, Market, Role, CHAIN_GENESIS, INSTRUCTIONS,
    SYSTEM,
};
use inference_marketplace::{
    instruction,
    pq_guard::{
        expected_proof_len, is_leaf_used, max_leaves, pq_action_hash, wots_digits,
        ACTION_ROTATE_PQ_ROOT, ACTION_SET_FEE, ACTION_SET_PAUSED, PQ_APPROVAL_TTL_SECONDS,
        PQ_MAX_CHUNK_BYTES, WOTS_LEN, WOTS_MAX_STEP,
    },
    MarketplaceError, PqGuard, ID,
};
use solana_instruction::Instruction;
use solana_signer::Signer;
use untethered_protocol::chain_types::{
    decode_anchor_account, pq_guard_pda as proto_pq_guard_pda, Config as ProtoConfig,
    PqGuard as ProtoPqGuard,
};

// Local deterministic RFC 8391-style SHA-256 WOTS+/XMSS test signer matching `pq_guard.rs`.
fn derive_chain_secret(master_seed: &[u8; 32], leaf_index: u16, chain_idx: u8) -> [u8; 32] {
    let mut buf = [0u8; 44];
    buf[0..7].copy_from_slice(b"PQG_SK\0");
    buf[7..39].copy_from_slice(master_seed);
    buf[39..43].copy_from_slice(&u32::from(leaf_index).to_le_bytes());
    buf[43] = chain_idx;
    sha256(&buf)
}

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

fn build_tree(master_seed: &[u8; 32], pub_seed: &[u8; 32], height: u8) -> Vec<Vec<[u8; 32]>> {
    let count = max_leaves(height) as usize;
    let mut levels: Vec<Vec<[u8; 32]>> = Vec::with_capacity(height as usize + 1);
    let mut leaves = Vec::with_capacity(count);
    for leaf_idx in 0..count {
        let leaf_le = (leaf_idx as u32).to_le_bytes();
        let mut leaf_acc = [0u8; 32];
        for chain_idx in 0..WOTS_LEN {
            let mut node = derive_chain_secret(master_seed, leaf_idx as u16, chain_idx as u8);
            for step in 0..WOTS_MAX_STEP {
                node = hash_chain_step(pub_seed, &leaf_le, chain_idx as u8, step, &node);
            }
            leaf_acc = fold_leaf_endpoint(pub_seed, &leaf_le, chain_idx as u8, &leaf_acc, &node);
        }
        leaves.push(leaf_acc);
    }
    levels.push(leaves);
    for level in 0..height {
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

fn sign_action(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    tree: &[Vec<[u8; 32]>],
    leaf_index: u16,
    action_hash: &[u8; 32],
) -> Vec<u8> {
    let height = (tree.len() - 1) as u8;
    let digits = wots_digits(action_hash);
    let leaf_le = u32::from(leaf_index).to_le_bytes();
    let mut proof = Vec::with_capacity(expected_proof_len(height).unwrap() as usize);
    for (chain_idx, &digit) in digits.iter().enumerate() {
        let mut node = derive_chain_secret(master_seed, leaf_index, chain_idx as u8);
        for step in 0..digit {
            node = hash_chain_step(pub_seed, &leaf_le, chain_idx as u8, step, &node);
        }
        proof.extend_from_slice(&node);
    }
    let mut idx = leaf_index as usize;
    for level_nodes in tree.iter().take(height as usize) {
        proof.extend_from_slice(&level_nodes[idx ^ 1]);
        idx >>= 1;
    }
    proof
}

fn pq_guard_addr() -> Address {
    pda(&[b"pq_guard"])
}

fn pq_proof_addr(payer: &Address) -> Address {
    pda(&[b"pq_proof", payer.as_ref()])
}

fn init_pq_guard_ix(
    market: &Market,
    merkle_root: [u8; 32],
    pub_seed: [u8; 32],
    tree_height: u8,
) -> Instruction {
    ix(
        instruction::InitPqGuard {
            merkle_root,
            pub_seed,
            tree_height,
        },
        vec![
            write(market.config),
            read(market.governance),
            write(pq_guard_addr()),
            signer(market.admin_vault, false),
            signer(market.deployer.pubkey(), true),
            read(INSTRUCTIONS),
            read(SYSTEM),
        ],
    )
}

fn upload_and_verify_proof(
    market: &mut Market,
    action_hash: [u8; 32],
    leaf_index: u16,
    proof: &[u8],
) -> u64 {
    let payer_pk = market.deployer.pubkey();
    let guard_pk = pq_guard_addr();
    let buf_pk = pq_proof_addr(&payer_pk);

    let init = ix(
        instruction::InitPqProof {
            action_hash,
            leaf_index,
        },
        vec![
            read(guard_pk),
            write(buf_pk),
            signer(payer_pk, true),
            read(SYSTEM),
        ],
    );
    send(&mut market.svm, &market.deployer, &[], &[init]).expect("init_pq_proof");

    let mut offset = 0usize;
    while offset < proof.len() {
        let end = (offset + PQ_MAX_CHUNK_BYTES).min(proof.len());
        let append = ix(
            instruction::AppendPqProofChunk {
                offset: offset as u16,
                chunk: proof[offset..end].to_vec(),
            },
            vec![write(buf_pk), signer(payer_pk, false)],
        );
        send(&mut market.svm, &market.deployer, &[], &[append]).expect("append_pq_proof_chunk");
        offset = end;
    }

    let verify = ix(
        instruction::VerifyPqAction {},
        vec![write(guard_pk), write(buf_pk), signer(payer_pk, true)],
    );
    let meta = send(&mut market.svm, &market.deployer, &[], &[verify]).expect("verify_pq_action");
    meta.compute_units_consumed
}

fn read_pq_guard(market: &Market) -> PqGuard {
    let data = market.data(&pq_guard_addr()).expect("pq_guard account");
    PqGuard::try_deserialize(&mut data.as_slice()).unwrap()
}

fn with_pq_guard_account(mut instruction: Instruction) -> Instruction {
    instruction.accounts.push(write(pq_guard_addr()));
    instruction
}

#[test]
fn pq_guard_full_lifecycle_height_8_chunked_upload_cu_and_rent_refund() {
    let mut market = Market::new();
    let master_seed = [0x13u8; 32];
    let pub_seed = [0x29u8; 32];
    // Height 8 = 256 one-time keys (2,400-byte proof -> 3 chunks: 900 + 900 + 600).
    let height = 8u8;
    let tree = build_tree(&master_seed, &pub_seed, height);
    let root = tree[height as usize][0];

    let init = init_pq_guard_ix(&market, root, pub_seed, height);
    market.send_as(Role::Admin, &[init]).expect("init_pq_guard");

    // Verify wire compatibility with `untethered-protocol` Borsh decoders.
    assert_eq!(
        pq_guard_addr().as_array(),
        &proto_pq_guard_pda(ID.as_array())
    );
    let proto_cfg: ProtoConfig =
        decode_anchor_account("Config", &market.data(&market.config).unwrap()).unwrap();
    assert!(proto_cfg.pq_guard_enabled);
    let proto_guard: ProtoPqGuard =
        decode_anchor_account("PqGuard", &market.data(&pq_guard_addr()).unwrap()).unwrap();
    assert!(proto_guard.enabled);
    assert_eq!(proto_guard.epoch, 1);
    assert_eq!(proto_guard.action_nonce, 1);
    assert_eq!(proto_guard.merkle_root, root);

    // 1. Omitting `PqGuard` from remaining_accounts fails closed.
    let fee_no_guard = market.set_fee_ix(market.admin_vault, 300);
    fails_with(
        market.send_as(Role::Admin, &[fee_no_guard]),
        0,
        MarketplaceError::PqApprovalRequired,
    );

    // 2. Passing `PqGuard` without prior WOTS+/XMSS verification also fails closed.
    let fee_unapproved = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 300));
    fails_with(
        market.send_as(Role::Admin, &[fee_unapproved]),
        0,
        MarketplaceError::PqApprovalRequired,
    );

    // 3. Upload chunked WOTS+/XMSS proof, verify on-chain, check CU and full rent refund.
    let payer_before = market
        .svm
        .get_account(&market.deployer.pubkey())
        .unwrap()
        .lamports;
    let action_hash = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_SET_FEE,
        1,
        &[&300u16.to_le_bytes()],
    );
    let proof = sign_action(&master_seed, &pub_seed, &tree, 0, &action_hash);
    assert_eq!(proof.len(), expected_proof_len(height).unwrap() as usize);

    let verify_cu = upload_and_verify_proof(&mut market, action_hash, 0, &proof);
    eprintln!("verify_pq_action (height {height}, 256-bit SHA-256 WOTS+/XMSS) CU = {verify_cu}");
    assert!(
        verify_cu < 190_000,
        "verify_pq_action CU must stay under default 200k tx budget, got {verify_cu}"
    );
    // Proof buffer must be closed and 100% of rent returned (only 5 txs * 5000 lamports in fees).
    let buf_after = market
        .svm
        .get_account(&pq_proof_addr(&market.deployer.pubkey()));
    assert!(
        buf_after.is_none() || buf_after.unwrap().lamports == 0,
        "proof_buffer must be closed after verify_pq_action"
    );
    let payer_after = market
        .svm
        .get_account(&market.deployer.pubkey())
        .unwrap()
        .lamports;
    assert!(
        payer_before - payer_after <= 30_000,
        "expected full rent refund (only tx fees deducted), lost {} lamports",
        payer_before - payer_after
    );

    let guard_after_verify = read_pq_guard(&market);
    assert_eq!(guard_after_verify.approved_action_hash, action_hash);
    assert_eq!(
        is_leaf_used(&guard_after_verify.used_bitmap, 0, height),
        Some(true)
    );

    // 4. Execute `set_fee(300)` via Admin CPI with `PqGuard` -> succeeds & consumes approval.
    let fee_approved = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 300));
    market
        .send_as(Role::Admin, &[fee_approved])
        .expect("set_fee with valid PQ approval");

    let cfg = market.config_state();
    assert_eq!(cfg.pending_fee_bps, 300);
    let guard_after_exec = read_pq_guard(&market);
    assert_eq!(guard_after_exec.approved_action_hash, [0u8; 32]);
    assert_eq!(guard_after_exec.approved_expires_at, 0);
    assert_eq!(guard_after_exec.action_nonce, 2);

    // 5. Re-executing without a fresh PQ proof fails closed.
    let fee_replay = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 300));
    fails_with(
        market.send_as(Role::Admin, &[fee_replay]),
        0,
        MarketplaceError::PqApprovalRequired,
    );
}

#[test]
fn pq_guard_rejects_leaf_replay_tampered_proof_wrong_action_and_expiry() {
    let mut market = Market::new();
    let master_seed = [0x51u8; 32];
    let pub_seed = [0x72u8; 32];
    let height = 3u8; // 8 leaves
    let tree = build_tree(&master_seed, &pub_seed, height);
    let root = tree[height as usize][0];

    let init = init_pq_guard_ix(&market, root, pub_seed, height);
    market.send_as(Role::Admin, &[init]).unwrap();

    // Spend leaf 0 on `set_fee(200)`.
    let h0 = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_SET_FEE,
        1,
        &[&200u16.to_le_bytes()],
    );
    let p0 = sign_action(&master_seed, &pub_seed, &tree, 0, &h0);
    upload_and_verify_proof(&mut market, h0, 0, &p0);
    let exec0 = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 200));
    market.send_as(Role::Admin, &[exec0]).unwrap();

    // 1. Reusing spent leaf 0 is rejected immediately at `init_pq_proof`.
    let payer_pk = market.deployer.pubkey();
    let buf_pk = pq_proof_addr(&payer_pk);
    let reuse_init = ix(
        instruction::InitPqProof {
            action_hash: h0,
            leaf_index: 0,
        },
        vec![
            read(pq_guard_addr()),
            write(buf_pk),
            signer(payer_pk, true),
            read(SYSTEM),
        ],
    );
    fails_with(
        send(&mut market.svm, &market.deployer, &[], &[reuse_init]),
        0,
        MarketplaceError::PqLeafAlreadyUsed,
    );

    // 2. 1-bit tampered proof on leaf 1 is rejected by `verify_pq_action`.
    let h1 = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_SET_FEE,
        2,
        &[&400u16.to_le_bytes()],
    );
    let mut bad_p1 = sign_action(&master_seed, &pub_seed, &tree, 1, &h1);
    bad_p1[333] ^= 0x01;
    let init_bad = ix(
        instruction::InitPqProof {
            action_hash: h1,
            leaf_index: 1,
        },
        vec![
            read(pq_guard_addr()),
            write(buf_pk),
            signer(payer_pk, true),
            read(SYSTEM),
        ],
    );
    send(&mut market.svm, &market.deployer, &[], &[init_bad]).unwrap();
    let mut off = 0usize;
    while off < bad_p1.len() {
        let end = (off + PQ_MAX_CHUNK_BYTES).min(bad_p1.len());
        let app = ix(
            instruction::AppendPqProofChunk {
                offset: off as u16,
                chunk: bad_p1[off..end].to_vec(),
            },
            vec![write(buf_pk), signer(payer_pk, false)],
        );
        send(&mut market.svm, &market.deployer, &[], &[app]).unwrap();
        off = end;
    }
    let verify_bad = ix(
        instruction::VerifyPqAction {},
        vec![
            write(pq_guard_addr()),
            write(buf_pk),
            signer(payer_pk, true),
        ],
    );
    fails_with(
        send(&mut market.svm, &market.deployer, &[], &[verify_bad]),
        0,
        MarketplaceError::InvalidPqProof,
    );

    // 3. Approve leaf 2 for `set_fee(400)`, verify wrong param `set_fee(500)` fails,
    //    then expire past TTL and verify `set_fee(400)` also fails.
    let other_payer = &market.buyer;
    let other_pk = other_payer.pubkey();
    let other_buf = pq_proof_addr(&other_pk);
    let good_p2 = sign_action(&master_seed, &pub_seed, &tree, 2, &h1);
    let init2 = ix(
        instruction::InitPqProof {
            action_hash: h1,
            leaf_index: 2,
        },
        vec![
            read(pq_guard_addr()),
            write(other_buf),
            signer(other_pk, true),
            read(SYSTEM),
        ],
    );
    send(&mut market.svm, &market.buyer, &[], &[init2]).unwrap();
    let mut off2 = 0usize;
    while off2 < good_p2.len() {
        let end = (off2 + PQ_MAX_CHUNK_BYTES).min(good_p2.len());
        let app = ix(
            instruction::AppendPqProofChunk {
                offset: off2 as u16,
                chunk: good_p2[off2..end].to_vec(),
            },
            vec![write(other_buf), signer(other_pk, false)],
        );
        send(&mut market.svm, &market.buyer, &[], &[app]).unwrap();
        off2 = end;
    }
    let verify2 = ix(
        instruction::VerifyPqAction {},
        vec![
            write(pq_guard_addr()),
            write(other_buf),
            signer(other_pk, true),
        ],
    );
    send(&mut market.svm, &market.buyer, &[], &[verify2]).unwrap();

    // Wrong parameter (500 vs 400) rejected.
    let wrong_fee = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 500));
    fails_with(
        market.send_as(Role::Admin, &[wrong_fee]),
        0,
        MarketplaceError::PqApprovalRequired,
    );

    // Expire approval past 1h TTL -> exact action now rejected.
    market.clock(100 + PQ_APPROVAL_TTL_SECONDS + 1);
    let expired_fee = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 400));
    fails_with(
        market.send_as(Role::Admin, &[expired_fee]),
        0,
        MarketplaceError::PqApprovalRequired,
    );
}

#[test]
fn pq_guard_preserves_guardian_emergency_fast_path_and_supports_root_rotation() {
    let mut market = Market::new();
    let master_seed_1 = [0xA1u8; 32];
    let pub_seed_1 = [0xB1u8; 32];
    let height = 3u8;
    let tree_1 = build_tree(&master_seed_1, &pub_seed_1, height);
    let root_1 = tree_1[height as usize][0];

    let init = init_pq_guard_ix(&market, root_1, pub_seed_1, height);
    market.send_as(Role::Admin, &[init]).unwrap();

    // 1. Guardian emergency pause & circuit-breaker tightening remain instant (no PQ proof needed).
    let pause_ix = market.set_paused_ix(market.guardian_vault, true);
    market
        .send_as(Role::Guardian, &[pause_ix])
        .expect("guardian emergency pause must bypass PQ queue");
    assert!(market.config_state().paused);

    // 2. Admin unpausing DOES require PQ proof.
    let unpause_no_pq = with_pq_guard_account(market.set_paused_ix(market.admin_vault, false));
    fails_with(
        market.send_as(Role::Admin, &[unpause_no_pq]),
        0,
        MarketplaceError::PqApprovalRequired,
    );

    let h_unpause = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_SET_PAUSED,
        1,
        &[&[0u8]],
    );
    let p_unpause = sign_action(&master_seed_1, &pub_seed_1, &tree_1, 0, &h_unpause);
    upload_and_verify_proof(&mut market, h_unpause, 0, &p_unpause);
    let unpause_ok = with_pq_guard_account(market.set_paused_ix(market.admin_vault, false));
    market
        .send_as(Role::Admin, &[unpause_ok])
        .expect("admin unpause with valid PQ approval");
    assert!(!market.config_state().paused);

    // 3. Rotate XMSS Merkle root from tree_1 -> tree_2 using leaf 1 of tree_1.
    let master_seed_2 = [0xC2u8; 32];
    let pub_seed_2 = [0xD2u8; 32];
    let tree_2 = build_tree(&master_seed_2, &pub_seed_2, height);
    let root_2 = tree_2[height as usize][0];

    let rotate_ix = ix(
        instruction::RotatePqRoot {
            new_merkle_root: root_2,
            new_pub_seed: pub_seed_2,
            new_tree_height: height,
        },
        vec![
            read(market.config),
            write(pq_guard_addr()),
            signer(market.admin_vault, false),
            read(INSTRUCTIONS),
        ],
    );
    // Rotation without PQ approval fails closed.
    fails_with(
        market.send_as(Role::Admin, std::slice::from_ref(&rotate_ix)),
        0,
        MarketplaceError::PqApprovalRequired,
    );

    let h_rot = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_ROTATE_PQ_ROOT,
        2,
        &[&root_2, &pub_seed_2, &[height]],
    );
    let p_rot = sign_action(&master_seed_1, &pub_seed_1, &tree_1, 1, &h_rot);
    upload_and_verify_proof(&mut market, h_rot, 1, &p_rot);
    market
        .send_as(Role::Admin, &[rotate_ix])
        .expect("rotate_pq_root with valid PQ approval");

    let rotated = read_pq_guard(&market);
    assert_eq!(rotated.epoch, 2);
    assert_eq!(rotated.action_nonce, 3);
    assert_eq!(rotated.merkle_root, root_2);
    assert_eq!(rotated.pub_seed, pub_seed_2);
    // Bitmap reset: leaf 0 of tree_2 is unused and works cleanly!
    assert_eq!(is_leaf_used(&rotated.used_bitmap, 0, height), Some(false));
    let h_fee = pq_action_hash(
        &CHAIN_GENESIS,
        ID.as_array(),
        ACTION_SET_FEE,
        3,
        &[&150u16.to_le_bytes()],
    );
    let p_fee = sign_action(&master_seed_2, &pub_seed_2, &tree_2, 0, &h_fee);
    upload_and_verify_proof(&mut market, h_fee, 0, &p_fee);
    let fee_after_rot = with_pq_guard_account(market.set_fee_ix(market.admin_vault, 150));
    market
        .send_as(Role::Admin, &[fee_after_rot])
        .expect("leaf 0 of rotated tree works");
    assert_eq!(market.config_state().pending_fee_bps, 150);
}
