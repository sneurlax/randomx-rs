use std::convert::TryInto;

use blake2::{Blake2b512, Digest};

use crate::pure::config::{BLAKE2_GENERATOR_OUTPUT_BYTES, BLAKE2_GENERATOR_SEED_BYTES};

#[derive(Debug, Clone)]
pub(crate) struct Blake2Generator {
    data: [u8; BLAKE2_GENERATOR_OUTPUT_BYTES],
    data_index: usize,
}

impl Blake2Generator {
    pub(crate) fn new(seed: &[u8]) -> Self {
        Self::new_with_nonce(seed, 0)
    }

    pub(crate) fn new_with_nonce(seed: &[u8], nonce: u32) -> Self {
        let mut data = [0u8; BLAKE2_GENERATOR_OUTPUT_BYTES];
        let seed_len = seed.len().min(BLAKE2_GENERATOR_SEED_BYTES);
        data[..seed_len].copy_from_slice(&seed[..seed_len]);
        data[BLAKE2_GENERATOR_SEED_BYTES..].copy_from_slice(&nonce.to_le_bytes());

        Self {
            data,
            data_index: BLAKE2_GENERATOR_OUTPUT_BYTES,
        }
    }

    pub(crate) fn next_byte(&mut self) -> u8 {
        self.ensure_available(1);
        let byte = self.data[self.data_index];
        self.data_index += 1;
        byte
    }

    pub(crate) fn next_u32(&mut self) -> u32 {
        self.ensure_available(4);
        let start = self.data_index;
        self.data_index += 4;
        u32::from_le_bytes(self.data[start..start + 4].try_into().unwrap())
    }

    fn ensure_available(&mut self, bytes_needed: usize) {
        if self.data_index + bytes_needed > BLAKE2_GENERATOR_OUTPUT_BYTES {
            let hash = Blake2b512::digest(self.data);
            self.data.copy_from_slice(&hash);
            self.data_index = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Blake2Generator;

    #[test]
    fn generator_matches_upstream_first_bytes() {
        let mut generator = Blake2Generator::new(b"test key 000");
        let mut bytes = [0u8; 16];
        for byte in &mut bytes {
            *byte = generator.next_byte();
        }

        assert_eq!(hex::encode(bytes), "d8ec4c1562f593799c9c6c76faf57a7b");
    }

    #[test]
    fn generator_matches_upstream_first_words() {
        let mut generator = Blake2Generator::new(b"test key 000");
        let words = [
            generator.next_u32(),
            generator.next_u32(),
            generator.next_u32(),
            generator.next_u32(),
        ];

        assert_eq!(words, [0x154cecd8, 0x7993f562, 0x766c9c9c, 0x7b7af5fa]);
    }

    #[test]
    fn generator_truncates_seed_to_upstream_limit() {
        let long_seed = [7u8; 80];
        let mut truncated = Blake2Generator::new(&long_seed);
        let mut explicit = Blake2Generator::new(&long_seed[..60]);

        for _ in 0..16 {
            assert_eq!(truncated.next_byte(), explicit.next_byte());
        }
    }
}
