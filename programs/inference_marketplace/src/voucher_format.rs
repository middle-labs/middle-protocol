pub(crate) const VOUCHER_LENGTH: usize = 156;
const VOUCHER_DOMAIN: [u8; 20] = *b"INFERENCE_CHANNEL_V2";

// Require one proof whose key, signature, and 156-byte message all refer to this instruction.
const PROOF_HEADER: [u8; 16] = [
    1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 156, 0, 255, 255,
];

pub(crate) fn encode_message(
    chain_genesis: &[u8; 32],
    program: &[u8; 32],
    channel: &[u8; 32],
    channel_id: &[u8; 32],
    cumulative: u64,
) -> [u8; VOUCHER_LENGTH] {
    let mut message = [0; VOUCHER_LENGTH];
    message[..20].copy_from_slice(&VOUCHER_DOMAIN);
    message[20..52].copy_from_slice(chain_genesis);
    message[52..84].copy_from_slice(program);
    message[84..116].copy_from_slice(channel);
    message[116..148].copy_from_slice(channel_id);
    message[148..].copy_from_slice(&cumulative.to_le_bytes());
    message
}

/// Checks the proof layout and binding. The Ed25519 precompile verifies the signature.
pub(crate) fn matches_proof(data: &[u8], buyer: &[u8; 32], message: &[u8; VOUCHER_LENGTH]) -> bool {
    data.len() == 112 + VOUCHER_LENGTH
        && data[..16] == PROOF_HEADER
        && data[16..48] == buyer[..]
        && data[112..] == message[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_fixes_field_offsets_and_little_endian_amount() {
        let message = encode_message(
            &[9; 32],
            &[1; 32],
            &[2; 32],
            &[3; 32],
            0x0102_0304_0506_0708,
        );
        assert_eq!(message.len(), 156);
        assert_eq!(&message[..20], b"INFERENCE_CHANNEL_V2");
        assert_eq!(message[20..52], [9; 32]);
        assert_eq!(message[52..84], [1; 32]);
        assert_eq!(message[84..116], [2; 32]);
        assert_eq!(message[116..148], [3; 32]);
        assert_eq!(message[148..], [8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn proof_requires_exact_layout_and_binding_but_delegates_signature_verification() {
        let buyer = [4; 32];
        let message = encode_message(&[9; 32], &[1; 32], &[2; 32], &[3; 32], 42);
        let mut data = [0; 269];
        data[..16].copy_from_slice(&[
            1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 156, 0, 255, 255,
        ]);
        data[16..48].copy_from_slice(&buyer);
        data[112..268].copy_from_slice(&message);

        assert!(matches_proof(&data[..268], &buyer, &message));
        data[48..112].fill(0xff);
        assert!(matches_proof(&data[..268], &buyer, &message));
        assert!(!matches_proof(&data[..267], &buyer, &message));
        assert!(!matches_proof(&data, &buyer, &message));
        assert!(!matches_proof(&data[..268], &[5; 32], &message));
        let different_genesis = encode_message(&[8; 32], &[1; 32], &[2; 32], &[3; 32], 42);
        assert!(!matches_proof(&data[..268], &buyer, &different_genesis));
        let different_amount = encode_message(&[9; 32], &[1; 32], &[2; 32], &[3; 32], 43);
        assert!(!matches_proof(&data[..268], &buyer, &different_amount));

        for offset in 0..16 {
            data[offset] ^= 1;
            assert!(!matches_proof(&data[..268], &buyer, &message));
            data[offset] ^= 1;
        }
    }

    fn decode_hex_bytes(hex: &str) -> Vec<u8> {
        let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        chunks
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn extract_json_str<'a>(block: &'a str, key: &str) -> &'a str {
        let needle = format!("\"{key}\": \"");
        let start = block.find(&needle).unwrap() + needle.len();
        let rest = &block[start..];
        let end = rest.find('"').unwrap();
        &rest[..end]
    }

    #[test]
    fn voucher_preimages_match_shared_conformance_vectors() {
        const FIXTURE: &str = include_str!("../../../fixtures/protocol-conformance.json");
        let vouchers_start = FIXTURE.find("\"vouchers\": [").unwrap();
        let intents_start = FIXTURE[vouchers_start..]
            .find("\"spendIntents\": [")
            .unwrap();
        let vouchers_section = &FIXTURE[vouchers_start..vouchers_start + intents_start];

        let mut count = 0usize;
        for chunk in vouchers_section.split('{').skip(1) {
            let block = chunk.split('}').next().unwrap();
            let chain_genesis: [u8; 32] =
                decode_hex_bytes(extract_json_str(block, "chainGenesisHex"))
                    .try_into()
                    .unwrap();
            let program: [u8; 32] = decode_hex_bytes(extract_json_str(block, "programHex"))
                .try_into()
                .unwrap();
            let channel: [u8; 32] = decode_hex_bytes(extract_json_str(block, "channelHex"))
                .try_into()
                .unwrap();
            let channel_id: [u8; 32] = decode_hex_bytes(extract_json_str(block, "channelIdHex"))
                .try_into()
                .unwrap();
            let cumulative: u64 = extract_json_str(block, "cumulative").parse().unwrap();
            let expected = decode_hex_bytes(extract_json_str(block, "expectedMessageHex"));

            let actual =
                encode_message(&chain_genesis, &program, &channel, &channel_id, cumulative);
            assert_eq!(actual.as_slice(), expected.as_slice());
            count += 1;
        }
        assert!(
            count >= 3,
            "expected at least 3 voucher conformance vectors"
        );
    }
}
