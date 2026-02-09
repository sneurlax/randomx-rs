use std::{
    convert::{TryFrom, TryInto},
    thread,
};

use crate::RandomXError;

use super::{
    cache::PureCache,
    config::{dataset_extra_items, CACHE_LINE_SIZE, DATASET_BASE_SIZE_BYTES},
};

pub(crate) type DatasetItem = [u8; crate::RANDOMX_DATASET_ITEM_SIZE];
pub(crate) const PURE_DATASET_ITEM_COUNT: u32 =
    (DATASET_BASE_SIZE_BYTES / CACHE_LINE_SIZE as u64 + dataset_extra_items()) as u32;

const SUPERSCALAR_MUL_0: u64 = 6_364_136_223_846_793_005;
const SUPERSCALAR_ADD_1: u64 = 9_298_411_001_130_361_340;
const SUPERSCALAR_ADD_2: u64 = 12_065_312_585_734_608_966;
const SUPERSCALAR_ADD_3: u64 = 9_306_329_213_124_626_780;
const SUPERSCALAR_ADD_4: u64 = 5_281_919_268_842_080_866;
const SUPERSCALAR_ADD_5: u64 = 10_536_153_434_571_861_004;
const SUPERSCALAR_ADD_6: u64 = 3_398_623_926_847_679_864;
const SUPERSCALAR_ADD_7: u64 = 9_549_104_520_008_361_294;
const MAX_DATASET_BUILD_THREADS: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct PureDataset {
    memory: Box<[u8]>,
    item_count: u32,
}

impl PureDataset {
    pub(crate) fn new(cache: &PureCache, start_item: u32) -> Result<Self, RandomXError> {
        let item_count = PURE_DATASET_ITEM_COUNT;
        if start_item >= item_count {
            return Err(RandomXError::CreationError(format!(
                "start must be less than item_count: start: {start_item}, item_count: {item_count}",
            )));
        }

        let total_bytes = usize::try_from(u64::from(item_count) * crate::RANDOMX_DATASET_ITEM_SIZE as u64)?;
        let mut memory = vec![0u8; total_bytes];
        let start = usize::try_from(u64::from(start_item) * crate::RANDOMX_DATASET_ITEM_SIZE as u64)?;
        let items_to_initialize = usize::try_from(item_count - start_item)?;
        let worker_count = thread::available_parallelism()
            .map(|parallelism| parallelism.get())
            .unwrap_or(1)
            .min(MAX_DATASET_BUILD_THREADS)
            .min(items_to_initialize.max(1));
        let chunk_items = items_to_initialize.div_ceil(worker_count);

        thread::scope(|scope| {
            let mut remaining = &mut memory[start..];
            let mut next_item = u64::from(start_item);

            while !remaining.is_empty() {
                let items_in_chunk = chunk_items.min(remaining.len() / crate::RANDOMX_DATASET_ITEM_SIZE);
                let bytes_in_chunk = items_in_chunk * crate::RANDOMX_DATASET_ITEM_SIZE;
                let (chunk, rest) = remaining.split_at_mut(bytes_in_chunk);
                let chunk_start = next_item;

                scope.spawn(move || {
                    for (offset, item_bytes) in chunk.chunks_exact_mut(crate::RANDOMX_DATASET_ITEM_SIZE).enumerate() {
                        fill_dataset_item(cache, item_bytes.try_into().unwrap(), chunk_start + offset as u64);
                    }
                });

                remaining = rest;
                next_item += items_in_chunk as u64;
            }
        });

        Ok(Self {
            memory: memory.into_boxed_slice(),
            item_count,
        })
    }

    pub(crate) const fn item_count() -> u32 {
        PURE_DATASET_ITEM_COUNT
    }

    pub(crate) fn memory(&self) -> &[u8] {
        &self.memory
    }

    pub(crate) fn item_range(&self, start_item: u32, item_count: u32) -> Result<Vec<u8>, RandomXError> {
        let total_items = usize::try_from(self.item_count)?;
        let start_item = usize::try_from(start_item)?;
        let item_count = usize::try_from(item_count)?;

        if start_item > total_items || item_count > total_items.saturating_sub(start_item) {
            return Err(RandomXError::ParameterError(format!(
                "dataset item range is out of bounds: start={start_item}, count={item_count}, total={total_items}",
            )));
        }

        let start = start_item
            .checked_mul(crate::RANDOMX_DATASET_ITEM_SIZE)
            .ok_or_else(|| RandomXError::Other("Dataset range start overflowed usize".to_string()))?;
        let len = item_count
            .checked_mul(crate::RANDOMX_DATASET_ITEM_SIZE)
            .ok_or_else(|| RandomXError::Other("Dataset range length overflowed usize".to_string()))?;

        Ok(self.memory[start..start + len].to_vec())
    }

    pub(crate) fn xor_dataset_line(&self, address: u64, registers: &mut [u64; 8]) -> Result<(), RandomXError> {
        let start = usize::try_from(address)?;
        let end = start
            .checked_add(crate::RANDOMX_DATASET_ITEM_SIZE)
            .ok_or_else(|| RandomXError::Other("Dataset line end overflowed usize".to_string()))?;
        if end > self.memory.len() {
            return Err(RandomXError::Other(format!(
                "dataset address {address} is out of bounds for {} bytes",
                self.memory.len()
            )));
        }

        let line = &self.memory[start..end];
        for (index, register) in registers.iter_mut().enumerate() {
            let offset = index * std::mem::size_of::<u64>();
            *register ^= u64::from_le_bytes(line[offset..offset + 8].try_into().unwrap());
        }
        Ok(())
    }
}

pub(crate) fn init_dataset_item(cache: &PureCache, item_number: u64) -> DatasetItem {
    let mut out = [0u8; crate::RANDOMX_DATASET_ITEM_SIZE];
    fill_dataset_item(cache, &mut out, item_number);
    out
}

fn fill_dataset_item(cache: &PureCache, out: &mut DatasetItem, item_number: u64) {
    let mut registers = [0u64; 8];
    let mut register_value = item_number;
    registers[0] = item_number.wrapping_add(1).wrapping_mul(SUPERSCALAR_MUL_0);
    registers[1] = registers[0] ^ SUPERSCALAR_ADD_1;
    registers[2] = registers[0] ^ SUPERSCALAR_ADD_2;
    registers[3] = registers[0] ^ SUPERSCALAR_ADD_3;
    registers[4] = registers[0] ^ SUPERSCALAR_ADD_4;
    registers[5] = registers[0] ^ SUPERSCALAR_ADD_5;
    registers[6] = registers[0] ^ SUPERSCALAR_ADD_6;
    registers[7] = registers[0] ^ SUPERSCALAR_ADD_7;

    for program in cache.programs() {
        let mix_block = get_mix_block(register_value, cache);
        super::superscalar::execute_superscalar(&mut registers, program, Some(cache.reciprocal_cache()));
        for index in 0..registers.len() {
            registers[index] ^= mix_block[index];
        }
        register_value = registers[program.address_register()];
    }

    for (chunk, word) in out.chunks_exact_mut(std::mem::size_of::<u64>()).zip(registers) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

pub(crate) fn dataset_item_range(cache: &PureCache, start_item: u32, item_count: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(item_count as usize * crate::RANDOMX_DATASET_ITEM_SIZE);
    for item_number in start_item..start_item.saturating_add(item_count) {
        bytes.extend_from_slice(&init_dataset_item(cache, u64::from(item_number)));
    }
    bytes
}

fn get_mix_block(register_value: u64, cache: &PureCache) -> [u64; 8] {
    let mask = (super::config::CACHE_SIZE_BYTES / super::config::CACHE_LINE_SIZE - 1) as u64;
    cache.memory().line_words((register_value & mask) as usize)
}

#[cfg(test)]
mod tests {
    use std::convert::TryInto;

    use crate::{
        oracle::{native_dataset_item_range, DatasetItemRange},
        pure::{
            cache::PureCache,
            dataset::{dataset_item_range, PURE_DATASET_ITEM_COUNT},
        },
        RandomXFlag,
    };

    fn total_dataset_items() -> u64 {
        u64::from(PURE_DATASET_ITEM_COUNT)
    }

    #[test]
    fn representative_dataset_items_match_native_oracle() {
        let key = b"test key 000";
        let cache = PureCache::new(RandomXFlag::default(), key).unwrap();
        let tail = total_dataset_items() as u32;

        for item_number in [tail - 1, tail - 64, tail - 4_096, tail - 32_768] {
            let expected =
                native_dataset_item_range(RandomXFlag::default(), key, DatasetItemRange::new(item_number, 1)).unwrap();
            assert_eq!(
                cache.dataset_item(u64::from(item_number)).as_slice(),
                expected.as_slice()
            );
        }
    }

    #[test]
    fn upstream_dataset_item_first_word_checkpoints_match() {
        let cache = PureCache::new(RandomXFlag::default(), b"test key 000").unwrap();
        for (item, expected) in [
            (0u64, 0x6805_88a8_5ae2_22db),
            (10_000_000u64, 0x7943_a1f6_186f_fb72),
            (20_000_000u64, 0x9035_244d_7180_95e1),
            (30_000_000u64, 0x145a_5091_f785_3099),
        ] {
            let item_bytes = cache.dataset_item(item);
            assert_eq!(u64::from_le_bytes(item_bytes[..8].try_into().unwrap()), expected);
        }
    }

    #[test]
    fn dataset_item_range_matches_native_oracle_for_small_windows() {
        let key = b"test key 000";
        let cache = PureCache::new(RandomXFlag::default(), key).unwrap();
        let start = total_dataset_items() as u32 - 8;
        let count = 4u32;

        let expected =
            native_dataset_item_range(RandomXFlag::default(), key, DatasetItemRange::new(start, count)).unwrap();
        let actual = dataset_item_range(&cache, start, count);
        assert_eq!(actual, expected);
    }

    #[test]
    fn cache_core_threads_legacy_and_v2_flags_without_full_memory_claims() {
        let key = b"test key 000";
        let start = total_dataset_items() as u32 - 2;
        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let cache = PureCache::new(flags, key).unwrap();
            let expected = native_dataset_item_range(flags, key, DatasetItemRange::new(start, 1)).unwrap();
            assert_eq!(cache.flags(), flags);
            assert_eq!(cache.dataset_item_range(start, 1), expected);
        }
    }
}
