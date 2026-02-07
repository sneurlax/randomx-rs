use crate::{
    pure::config::{ARGON_ITERATIONS, ARGON_LANES, ARGON_MEMORY_KIB, ARGON_SALT},
    RandomXError,
};

pub(crate) const ARGON2_SYNC_POINTS: u32 = 4;
pub(crate) const ARGON2_BLOCK_SIZE: usize = 1024;
pub(crate) const ARGON2_QWORDS_IN_BLOCK: usize = ARGON2_BLOCK_SIZE / std::mem::size_of::<u64>();

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArgonBlock {
    words: [u64; ARGON2_QWORDS_IN_BLOCK],
}

impl Default for ArgonBlock {
    fn default() -> Self {
        Self {
            words: [0; ARGON2_QWORDS_IN_BLOCK],
        }
    }
}

impl ArgonBlock {
    pub(crate) fn words(&self) -> &[u64; ARGON2_QWORDS_IN_BLOCK] {
        &self.words
    }

    pub(crate) fn words_mut(&mut self) -> &mut [u64; ARGON2_QWORDS_IN_BLOCK] {
        &mut self.words
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArgonMemory {
    blocks: Vec<ArgonBlock>,
}

impl ArgonMemory {
    pub(crate) fn new() -> Self {
        Self {
            blocks: vec![ArgonBlock::default(); ARGON_MEMORY_KIB as usize],
        }
    }

    pub(crate) fn blocks(&self) -> &[ArgonBlock] {
        &self.blocks
    }

    pub(crate) fn block(&self, index: usize) -> &ArgonBlock {
        &self.blocks[index]
    }

    pub(crate) fn block_mut(&mut self, index: usize) -> &mut ArgonBlock {
        &mut self.blocks[index]
    }

    pub(crate) fn line_words(&self, line_index: usize) -> [u64; 8] {
        let block_index = line_index / 16;
        let word_index = (line_index % 16) * 8;
        let mut words = [0u64; 8];
        words.copy_from_slice(&self.blocks[block_index].words[word_index..word_index + 8]);
        words
    }

    pub(crate) fn to_le_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.blocks.len() * ARGON2_BLOCK_SIZE);
        for block in &self.blocks {
            for word in block.words {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        }
        bytes
    }
}

pub(crate) fn initialize_argon_memory(_key: &[u8]) -> Result<ArgonMemory, RandomXError> {
    let _ = (ARGON_ITERATIONS, ARGON_LANES, ARGON_SALT);
    todo!("argon2 cache initialization is not implemented")
}
