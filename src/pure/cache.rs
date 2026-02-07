use crate::{RandomXError, RandomXFlag};

use super::{
    argon2::ArgonMemory,
    superscalar::{SuperscalarProgram, SuperscalarProgramList},
};

#[derive(Debug, Clone)]
pub(crate) struct PureCache {
    flags: RandomXFlag,
    key: Vec<u8>,
    memory: ArgonMemory,
    programs: SuperscalarProgramList,
    reciprocal_cache: Vec<u64>,
}

impl PureCache {
    pub(crate) fn new(flags: RandomXFlag, key: &[u8]) -> Result<Self, RandomXError> {
        let _ = (flags, key);
        todo!("pure cache initialization is not implemented")
    }

    pub(crate) fn flags(&self) -> RandomXFlag {
        self.flags
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }

    pub(crate) fn memory(&self) -> &ArgonMemory {
        &self.memory
    }

    pub(crate) fn memory_bytes(&self) -> Vec<u8> {
        self.memory.to_le_bytes()
    }

    pub(crate) fn programs(&self) -> &[SuperscalarProgram] {
        &self.programs
    }

    pub(crate) fn reciprocal_cache(&self) -> &[u64] {
        &self.reciprocal_cache
    }

    pub(crate) fn dataset_item(&self, _item_number: u64) -> [u8; crate::RANDOMX_DATASET_ITEM_SIZE] {
        todo!("pure dataset item generation is not implemented")
    }

    pub(crate) fn dataset_item_range(&self, _start_item: u32, _item_count: u32) -> Vec<u8> {
        todo!("pure dataset item range generation is not implemented")
    }
}
