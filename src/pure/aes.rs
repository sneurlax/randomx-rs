use std::convert::TryInto;

use super::registers::Vec128;

const AES_HASH_1R_STATE0: [u32; 4] = [0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d];
const AES_HASH_1R_STATE1: [u32; 4] = [0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e];
const AES_HASH_1R_STATE2: [u32; 4] = [0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017];
const AES_HASH_1R_STATE3: [u32; 4] = [0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c];
const AES_HASH_1R_XKEY0: [u32; 4] = [0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389];
const AES_HASH_1R_XKEY1: [u32; 4] = [0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1];

const AES_GEN_1R_KEY0: [u32; 4] = [0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553];
const AES_GEN_1R_KEY1: [u32; 4] = [0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07];
const AES_GEN_1R_KEY2: [u32; 4] = [0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1];
const AES_GEN_1R_KEY3: [u32; 4] = [0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135];

const AES_GEN_4R_KEY0: [u32; 4] = [0x99e5d23f, 0x2f546d2b, 0xd1833ddb, 0x6421aadd];
const AES_GEN_4R_KEY1: [u32; 4] = [0xa5dfcde5, 0x06f79d53, 0xb6913f55, 0xb20e3450];
const AES_GEN_4R_KEY2: [u32; 4] = [0x171c02bf, 0x0aa4679f, 0x515e7baf, 0x5c3ed904];
const AES_GEN_4R_KEY3: [u32; 4] = [0xd8ded291, 0xcd673785, 0xe78f5d08, 0x85623763];
const AES_GEN_4R_KEY4: [u32; 4] = [0x229effb4, 0x3d518b6d, 0xe3d6a7a6, 0xb5826f73];
const AES_GEN_4R_KEY5: [u32; 4] = [0xb272b7d2, 0xe9024d4e, 0x9c10b3d9, 0xc7566bf3];
const AES_GEN_4R_KEY6: [u32; 4] = [0xf63befa7, 0x2ba9660a, 0xf765a38b, 0xf273c9e7];
const AES_GEN_4R_KEY7: [u32; 4] = [0xc0b0762d, 0x0c06d1fd, 0x915839de, 0x7a7cd609];

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0x00 }
}

fn mul(mut x: u8, mut y: u8) -> u8 {
    let mut out = 0u8;
    while y != 0 {
        if y & 1 != 0 {
            out ^= x;
        }
        x = xtime(x);
        y >>= 1;
    }
    out
}

fn add_round_key(mut state: [u8; 16], key: [u8; 16]) -> [u8; 16] {
    for (value, round_key) in state.iter_mut().zip(key) {
        *value ^= round_key;
    }
    state
}

fn sub_bytes(mut state: [u8; 16]) -> [u8; 16] {
    for value in &mut state {
        *value = AES_SBOX[*value as usize];
    }
    state
}

fn inv_sub_bytes(mut state: [u8; 16]) -> [u8; 16] {
    for value in &mut state {
        *value = AES_INV_SBOX[*value as usize];
    }
    state
}

fn shift_rows(state: [u8; 16]) -> [u8; 16] {
    [
        state[0], state[5], state[10], state[15], state[4], state[9], state[14], state[3], state[8], state[13],
        state[2], state[7], state[12], state[1], state[6], state[11],
    ]
}

fn inv_shift_rows(state: [u8; 16]) -> [u8; 16] {
    [
        state[0], state[13], state[10], state[7], state[4], state[1], state[14], state[11], state[8], state[5],
        state[2], state[15], state[12], state[9], state[6], state[3],
    ]
}

fn mix_columns(mut state: [u8; 16]) -> [u8; 16] {
    for column in 0..4 {
        let offset = column * 4;
        let s0 = state[offset];
        let s1 = state[offset + 1];
        let s2 = state[offset + 2];
        let s3 = state[offset + 3];
        state[offset] = mul(s0, 2) ^ mul(s1, 3) ^ s2 ^ s3;
        state[offset + 1] = s0 ^ mul(s1, 2) ^ mul(s2, 3) ^ s3;
        state[offset + 2] = s0 ^ s1 ^ mul(s2, 2) ^ mul(s3, 3);
        state[offset + 3] = mul(s0, 3) ^ s1 ^ s2 ^ mul(s3, 2);
    }
    state
}

fn inv_mix_columns(mut state: [u8; 16]) -> [u8; 16] {
    for column in 0..4 {
        let offset = column * 4;
        let s0 = state[offset];
        let s1 = state[offset + 1];
        let s2 = state[offset + 2];
        let s3 = state[offset + 3];
        state[offset] = mul(s0, 14) ^ mul(s1, 11) ^ mul(s2, 13) ^ mul(s3, 9);
        state[offset + 1] = mul(s0, 9) ^ mul(s1, 14) ^ mul(s2, 11) ^ mul(s3, 13);
        state[offset + 2] = mul(s0, 13) ^ mul(s1, 9) ^ mul(s2, 14) ^ mul(s3, 11);
        state[offset + 3] = mul(s0, 11) ^ mul(s1, 13) ^ mul(s2, 9) ^ mul(s3, 14);
    }
    state
}

fn vec_from_words(words: [u32; 4]) -> Vec128 {
    Vec128::from_u32_words(words[0], words[1], words[2], words[3])
}

pub(crate) fn soft_aesenc(input: Vec128, key: Vec128) -> Vec128 {
    let state = mix_columns(shift_rows(sub_bytes(input.to_bytes())));
    Vec128::from_bytes(add_round_key(state, key.to_bytes()))
}

pub(crate) fn soft_aesdec(input: Vec128, key: Vec128) -> Vec128 {
    let state = inv_mix_columns(inv_sub_bytes(inv_shift_rows(input.to_bytes())));
    Vec128::from_bytes(add_round_key(state, key.to_bytes()))
}

pub(crate) fn fill_aes_1r_x4(state: &mut [u8; 64], output: &mut [u8]) {
    assert_eq!(output.len() % 64, 0);

    let key0 = vec_from_words(AES_GEN_1R_KEY0);
    let key1 = vec_from_words(AES_GEN_1R_KEY1);
    let key2 = vec_from_words(AES_GEN_1R_KEY2);
    let key3 = vec_from_words(AES_GEN_1R_KEY3);

    let mut state0 = Vec128::from_bytes(state[..16].try_into().unwrap());
    let mut state1 = Vec128::from_bytes(state[16..32].try_into().unwrap());
    let mut state2 = Vec128::from_bytes(state[32..48].try_into().unwrap());
    let mut state3 = Vec128::from_bytes(state[48..64].try_into().unwrap());

    for chunk in output.chunks_exact_mut(64) {
        state0 = soft_aesdec(state0, key0);
        state1 = soft_aesenc(state1, key1);
        state2 = soft_aesdec(state2, key2);
        state3 = soft_aesenc(state3, key3);

        chunk[..16].copy_from_slice(&state0.to_bytes());
        chunk[16..32].copy_from_slice(&state1.to_bytes());
        chunk[32..48].copy_from_slice(&state2.to_bytes());
        chunk[48..64].copy_from_slice(&state3.to_bytes());
    }

    state[..16].copy_from_slice(&state0.to_bytes());
    state[16..32].copy_from_slice(&state1.to_bytes());
    state[32..48].copy_from_slice(&state2.to_bytes());
    state[48..64].copy_from_slice(&state3.to_bytes());
}

pub(crate) fn fill_aes_4r_x4(state: &[u8; 64], output: &mut [u8]) {
    assert_eq!(output.len() % 64, 0);

    let mut state0 = Vec128::from_bytes(state[..16].try_into().unwrap());
    let mut state1 = Vec128::from_bytes(state[16..32].try_into().unwrap());
    let mut state2 = Vec128::from_bytes(state[32..48].try_into().unwrap());
    let mut state3 = Vec128::from_bytes(state[48..64].try_into().unwrap());

    let keys = [
        vec_from_words(AES_GEN_4R_KEY0),
        vec_from_words(AES_GEN_4R_KEY1),
        vec_from_words(AES_GEN_4R_KEY2),
        vec_from_words(AES_GEN_4R_KEY3),
        vec_from_words(AES_GEN_4R_KEY4),
        vec_from_words(AES_GEN_4R_KEY5),
        vec_from_words(AES_GEN_4R_KEY6),
        vec_from_words(AES_GEN_4R_KEY7),
    ];

    for chunk in output.chunks_exact_mut(64) {
        state0 = soft_aesdec(state0, keys[0]);
        state1 = soft_aesenc(state1, keys[0]);
        state2 = soft_aesdec(state2, keys[4]);
        state3 = soft_aesenc(state3, keys[4]);

        state0 = soft_aesdec(state0, keys[1]);
        state1 = soft_aesenc(state1, keys[1]);
        state2 = soft_aesdec(state2, keys[5]);
        state3 = soft_aesenc(state3, keys[5]);

        state0 = soft_aesdec(state0, keys[2]);
        state1 = soft_aesenc(state1, keys[2]);
        state2 = soft_aesdec(state2, keys[6]);
        state3 = soft_aesenc(state3, keys[6]);

        state0 = soft_aesdec(state0, keys[3]);
        state1 = soft_aesenc(state1, keys[3]);
        state2 = soft_aesdec(state2, keys[7]);
        state3 = soft_aesenc(state3, keys[7]);

        chunk[..16].copy_from_slice(&state0.to_bytes());
        chunk[16..32].copy_from_slice(&state1.to_bytes());
        chunk[32..48].copy_from_slice(&state2.to_bytes());
        chunk[48..64].copy_from_slice(&state3.to_bytes());
    }
}

pub(crate) fn hash_aes_1r_x4(input: &[u8], hash: &mut [u8; 64]) {
    assert_eq!(input.len() % 64, 0);

    let mut state0 = vec_from_words(AES_HASH_1R_STATE0);
    let mut state1 = vec_from_words(AES_HASH_1R_STATE1);
    let mut state2 = vec_from_words(AES_HASH_1R_STATE2);
    let mut state3 = vec_from_words(AES_HASH_1R_STATE3);

    for chunk in input.chunks_exact(64) {
        state0 = soft_aesenc(state0, Vec128::from_bytes(chunk[..16].try_into().unwrap()));
        state1 = soft_aesdec(state1, Vec128::from_bytes(chunk[16..32].try_into().unwrap()));
        state2 = soft_aesenc(state2, Vec128::from_bytes(chunk[32..48].try_into().unwrap()));
        state3 = soft_aesdec(state3, Vec128::from_bytes(chunk[48..64].try_into().unwrap()));
    }

    let xkey0 = vec_from_words(AES_HASH_1R_XKEY0);
    let xkey1 = vec_from_words(AES_HASH_1R_XKEY1);

    state0 = soft_aesenc(state0, xkey0);
    state1 = soft_aesdec(state1, xkey0);
    state2 = soft_aesenc(state2, xkey0);
    state3 = soft_aesdec(state3, xkey0);

    state0 = soft_aesenc(state0, xkey1);
    state1 = soft_aesdec(state1, xkey1);
    state2 = soft_aesenc(state2, xkey1);
    state3 = soft_aesdec(state3, xkey1);

    hash[..16].copy_from_slice(&state0.to_bytes());
    hash[16..32].copy_from_slice(&state1.to_bytes());
    hash[32..48].copy_from_slice(&state2.to_bytes());
    hash[48..64].copy_from_slice(&state3.to_bytes());
}

#[cfg(test)]
mod tests {
    use super::{fill_aes_1r_x4, fill_aes_4r_x4, hash_aes_1r_x4};

    #[test]
    fn aes_generator_1r_matches_upstream_vector() {
        let mut state = [0u8; 64];
        let seed = hex::decode("6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7").unwrap();
        state[..seed.len()].copy_from_slice(&seed);
        let mut output = [0u8; 64];
        fill_aes_1r_x4(&mut state, &mut output);
        assert_eq!(
            hex::encode(&output[..32]),
            "fa89397dd6ca422513aeadba3f124b5540324c4ad4b6db434394307a17c833ab"
        );
    }

    #[test]
    fn aes_hash_1r_is_stable_on_zero_input() {
        let input = vec![0u8; 64];
        let mut hash = [0u8; 64];
        hash_aes_1r_x4(&input, &mut hash);
        assert_ne!(hash, [0u8; 64]);
    }

    #[test]
    fn aes_generator_4r_matches_upstream_reference_dump() {
        let mut state = [0u8; 64];
        let seed = hex::decode("6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7").unwrap();
        state[..seed.len()].copy_from_slice(&seed);
        let mut output = vec![0u8; std::mem::size_of::<crate::pure::program::Program>()];
        fill_aes_4r_x4(&state, &mut output);
        assert_eq!(
            hex::encode(&output[..64]),
            "7596e422dba53fa5c112391178256860b4124e33c3c1a6285fa051a3c0a79ab4c9ae1320506ab932d5ad00e6145cd658554d4c885ce082b23031cd407103e724"
        );
    }

    #[test]
    fn aes_hash_1r_matches_upstream_reference_dump() {
        let scratch = hex::decode(
            "7596e422dba53fa5c112391178256860b4124e33c3c1a6285fa051a3c0a79ab4c9ae1320506ab932d5ad00e6145cd658554d4c885ce082b23031cd407103e724",
        )
        .unwrap();
        let mut hash = [0u8; 64];
        hash_aes_1r_x4(&scratch, &mut hash);
        assert_eq!(
            hex::encode(hash),
            "767ebfeddd2f71d2a68c34e2d6c67862658fa3c8097fe36f1841b34336dfac7d0c27243e3050959cb6266f7edd0b86e7e85a084651bd5f0de6ba5c859caab135"
        );
    }
}
