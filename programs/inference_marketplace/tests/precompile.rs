mod common;

use common::{proof, send};
use litesvm::LiteSVM;
use solana_keypair::Keypair;
use solana_signer::Signer;

#[test]
fn litesvm_checks_voucher_signatures_before_execution() {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let buyer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let valid = proof(&buyer, payer.pubkey(), 400);
    send(&mut svm, &payer, &[], std::slice::from_ref(&valid)).unwrap();
    for offset in [16, 48, 111, 112] {
        let mut invalid = valid.clone();
        invalid.data[offset] ^= 0x80;
        assert!(send(&mut svm, &payer, &[], &[invalid]).is_err());
    }
    send(&mut svm, &payer, &[], &[valid]).unwrap();
}
