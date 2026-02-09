use crate::{RandomXError, RandomXFlag};

use super::{
    argon2::{initialize_argon_memory, ArgonMemory},
    dataset::{dataset_item_range, init_dataset_item},
    superscalar::{
        empty_program_list, generate_superscalar_program, SuperscalarInstructionType, SuperscalarProgram,
        SuperscalarProgramList,
    },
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
        let memory = initialize_argon_memory(key)?;
        let mut programs = empty_program_list();
        let mut reciprocal_cache = Vec::new();
        let mut generator = super::blake2_generator::Blake2Generator::new(key);

        for program in &mut programs {
            *program = generate_superscalar_program(&mut generator);
            for index in 0..program.size() {
                let instruction = program.instruction_mut(index);
                if instruction.opcode == SuperscalarInstructionType::ImulRcp as u8 {
                    let reciprocal = crate::pure::reciprocal::reciprocal(instruction.imm32());
                    instruction.set_imm32(reciprocal_cache.len() as u32);
                    reciprocal_cache.push(reciprocal);
                }
            }
        }

        Ok(Self {
            flags,
            key: key.to_vec(),
            memory,
            programs,
            reciprocal_cache,
        })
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

    pub(crate) fn memory_bytes_ref(&self) -> &[u8] {
        self.memory.as_le_bytes()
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

    pub(crate) fn dataset_item(&self, item_number: u64) -> [u8; crate::RANDOMX_DATASET_ITEM_SIZE] {
        init_dataset_item(self, item_number)
    }

    pub(crate) fn dataset_item_range(&self, start_item: u32, item_count: u32) -> Vec<u8> {
        dataset_item_range(self, start_item, item_count)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::TryInto;

    use super::PureCache;
    use crate::{oracle::native_cache_bytes, RandomXFlag};

    fn word_at(bytes: &[u8], index: usize) -> u64 {
        let start = index * std::mem::size_of::<u64>();
        u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
    }

    #[test]
    fn pure_cache_initialization_matches_native_word_checkpoints() {
        let key = b"test key 000";
        let cache = PureCache::new(RandomXFlag::default(), key).unwrap();
        let native = native_cache_bytes(RandomXFlag::default(), key).unwrap();
        let pure = cache.memory_bytes();

        for index in [0usize, 1_568_413, 33_554_431] {
            assert_eq!(word_at(&pure, index), word_at(&native, index));
        }
    }

    #[test]
    fn pure_cache_source_does_not_reference_native_cache_init() {
        let source = include_str!("cache.rs");
        assert!(!source.contains(concat!("randomx_init_", "cache")));
        assert!(!source.contains(concat!("randomx_alloc_", "cache")));
    }
}
