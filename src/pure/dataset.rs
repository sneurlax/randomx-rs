use super::cache::PureCache;

pub(crate) type DatasetItem = [u8; crate::RANDOMX_DATASET_ITEM_SIZE];

const SUPERSCALAR_MUL_0: u64 = 6_364_136_223_846_793_005;
const SUPERSCALAR_ADD_1: u64 = 9_298_411_001_130_361_340;
const SUPERSCALAR_ADD_2: u64 = 12_065_312_585_734_608_966;
const SUPERSCALAR_ADD_3: u64 = 9_306_329_213_124_626_780;
const SUPERSCALAR_ADD_4: u64 = 5_281_919_268_842_080_866;
const SUPERSCALAR_ADD_5: u64 = 10_536_153_434_571_861_004;
const SUPERSCALAR_ADD_6: u64 = 3_398_623_926_847_679_864;
const SUPERSCALAR_ADD_7: u64 = 9_549_104_520_008_361_294;

pub(crate) fn init_dataset_item(cache: &PureCache, item_number: u64) -> DatasetItem {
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

    let mut out = [0u8; crate::RANDOMX_DATASET_ITEM_SIZE];
    for (chunk, word) in out.chunks_exact_mut(std::mem::size_of::<u64>()).zip(registers) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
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
    use crate::{
        oracle::{native_dataset_item_range, DatasetItemRange},
        pure::{cache::PureCache, config::dataset_extra_items, dataset::dataset_item_range},
        RandomXFlag,
    };

    fn total_dataset_items() -> u64 {
        super::super::config::DATASET_BASE_SIZE_BYTES / super::super::config::CACHE_LINE_SIZE as u64
            + dataset_extra_items()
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
