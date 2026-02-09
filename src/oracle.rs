use crate::{RandomXBackend, RandomXCache, RandomXDataset, RandomXError, RandomXFlag, RandomXVM};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Selects the native oracle mode.
pub enum RandomXOracleMode {
    Light,
    FullMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Identifies a native dataset slice.
pub struct DatasetItemRange {
    pub start: u32,
    pub count: u32,
}

impl DatasetItemRange {
    pub const fn new(start: u32, count: u32) -> Self {
        Self { start, count }
    }
}

/// Returns native cache bytes for parity checks.
pub fn native_cache_bytes(flags: RandomXFlag, key: &[u8]) -> Result<Vec<u8>, RandomXError> {
    let cache = RandomXCache::new_with_backend(RandomXBackend::Native, flags, key)?;
    cache.get_data()
}

/// Returns native dataset bytes for parity checks.
///
/// Starts initialization at `range.start` so callers can sample a suffix without copying the full dataset.
pub fn native_dataset_item_range(
    flags: RandomXFlag,
    key: &[u8],
    range: DatasetItemRange,
) -> Result<Vec<u8>, RandomXError> {
    let cache = RandomXCache::new_with_backend(RandomXBackend::Native, flags, key)?;
    let dataset = RandomXDataset::new_with_backend(RandomXBackend::Native, flags, cache, range.start)?;
    dataset.item_range(range.start, range.count)
}

/// Computes a native hash for the given key and mode.
pub fn native_hash(
    flags: RandomXFlag,
    key: &[u8],
    input: &[u8],
    mode: RandomXOracleMode,
) -> Result<Vec<u8>, RandomXError> {
    let cache = RandomXCache::new_with_backend(RandomXBackend::Native, flags, key)?;
    let vm = match mode {
        RandomXOracleMode::Light => RandomXVM::new_with_backend(RandomXBackend::Native, flags, Some(cache), None)?,
        RandomXOracleMode::FullMemory => {
            let dataset = RandomXDataset::new_with_backend(RandomXBackend::Native, flags, cache.clone(), 0)?;
            RandomXVM::new_with_backend(RandomXBackend::Native, flags, None, Some(dataset))?
        },
    };
    vm.calculate_hash(input)
}

#[cfg(test)]
mod tests {
    use crate::{
        oracle::{native_cache_bytes, native_dataset_item_range, native_hash, DatasetItemRange, RandomXOracleMode},
        RandomXFlag,
    };

    #[test]
    fn native_cache_oracle_matches_expected_length() {
        let cache = native_cache_bytes(RandomXFlag::default(), b"Key").unwrap();
        assert_eq!(cache.len(), crate::RANDOMX_CACHE_SIZE_BYTES);
    }

    #[test]
    fn native_dataset_range_oracle_returns_requested_items() {
        let bytes = native_dataset_item_range(RandomXFlag::default(), b"Key", DatasetItemRange::new(0, 2)).unwrap();
        assert_eq!(bytes.len(), 2 * crate::RANDOMX_DATASET_ITEM_SIZE);
    }

    #[test]
    fn native_hash_oracle_matches_light_mode_wrapper() {
        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2;
        let expected = native_hash(flags, b"test key 000", b"This is a test", RandomXOracleMode::Light).unwrap();
        assert_eq!(
            expected,
            hex::decode("22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f").unwrap()
        );
    }
}
