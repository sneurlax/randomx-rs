use std::{
    convert::TryFrom,
    fmt,
    ptr::{self, NonNull},
    slice,
    sync::{Arc, Mutex},
};

use libc::{c_ulong, c_void};

use crate::{
    bindings::{
        randomx_alloc_cache, randomx_alloc_dataset, randomx_cache, randomx_calculate_hash,
        randomx_calculate_hash_first, randomx_calculate_hash_last, randomx_calculate_hash_next, randomx_create_vm,
        randomx_dataset, randomx_dataset_item_count, randomx_destroy_vm, randomx_get_cache_memory,
        randomx_get_dataset_memory, randomx_init_cache, randomx_init_dataset, randomx_release_cache,
        randomx_release_dataset, randomx_vm, randomx_vm_set_cache, randomx_vm_set_dataset,
    },
    pure::{
        cache::PureCache,
        dataset::PureDataset,
        vm::{allocate_scratchpad, calculate_full_hash_with_scratchpad, calculate_light_hash_with_scratchpad},
    },
    RandomXError, RandomXFlag, RANDOMX_CACHE_SIZE_BYTES, RANDOMX_DATASET_ITEM_SIZE, RANDOMX_HASH_SIZE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Selects the RandomX implementation.
pub enum RandomXBackend {
    /// Use the native library.
    Native,
    /// Use the pure Rust transliteration.
    PureRust,
}

impl Default for RandomXBackend {
    fn default() -> Self {
        Self::Native
    }
}

impl fmt::Display for RandomXBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native => f.write_str("native"),
            Self::PureRust => f.write_str("pure-rust"),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PureCacheHandle {
    cache: PureCache,
}

#[derive(Debug)]
pub(crate) struct PureDatasetHandle {
    dataset: PureDataset,
}

#[derive(Debug)]
pub(crate) struct PureVmHandle {
    flags: RandomXFlag,
    source: PureVmSource,
    scratchpad: Mutex<Box<[u8]>>,
}

#[derive(Debug)]
enum PureVmSource {
    Cache(Arc<PureCacheHandle>),
    Dataset(Arc<PureDatasetHandle>),
}

impl PureCacheHandle {
    pub(crate) fn new(flags: RandomXFlag, key: &[u8]) -> Result<Self, RandomXError> {
        Ok(Self {
            cache: PureCache::new(flags, key)?,
        })
    }

    pub(crate) fn cache(&self) -> &PureCache {
        &self.cache
    }

    pub(crate) fn memory(&self) -> &[u8] {
        self.cache.memory_bytes_ref()
    }

    #[cfg(test)]
    pub(crate) fn dataset_item_range(&self, start_item: u32, item_count: u32) -> Vec<u8> {
        self.cache.dataset_item_range(start_item, item_count)
    }
}

impl PureDatasetHandle {
    pub(crate) fn new(cache: Arc<PureCacheHandle>, start: u32) -> Result<Self, RandomXError> {
        Ok(Self {
            dataset: PureDataset::new(cache.cache(), start)?,
        })
    }

    pub(crate) fn dataset(&self) -> &PureDataset {
        &self.dataset
    }

    pub(crate) fn memory(&self) -> &[u8] {
        self.dataset.memory()
    }

    pub(crate) fn item_range(&self, start_item: u32, item_count: u32) -> Result<Vec<u8>, RandomXError> {
        self.dataset.item_range(start_item, item_count)
    }
}

impl PureVmHandle {
    pub(crate) fn new(
        flags: RandomXFlag,
        cache: Option<Arc<PureCacheHandle>>,
        dataset: Option<Arc<PureDatasetHandle>>,
    ) -> Result<Self, RandomXError> {
        let source = if flags.contains(RandomXFlag::FLAG_FULL_MEM) {
            PureVmSource::Dataset(dataset.ok_or_else(|| {
                RandomXError::FlagConfigError("No dataset and FLAG_FULL_MEM set".to_string())
            })?)
        } else {
            PureVmSource::Cache(cache.ok_or_else(|| {
                RandomXError::FlagConfigError("No cache and FLAG_FULL_MEM not set".to_string())
            })?)
        };

        Ok(Self {
            flags,
            source,
            scratchpad: Mutex::new(allocate_scratchpad()),
        })
    }

    pub(crate) fn set_cache(&mut self, cache: Arc<PureCacheHandle>) {
        self.source = PureVmSource::Cache(cache);
    }

    pub(crate) fn set_dataset(&mut self, dataset: Arc<PureDatasetHandle>) {
        self.source = PureVmSource::Dataset(dataset);
    }

    pub(crate) fn calculate_hash(&self, input: &[u8]) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
        let mut scratchpad = self
            .scratchpad
            .lock()
            .map_err(|_| RandomXError::Other("pure VM scratchpad mutex was poisoned".to_string()))?;
        match &self.source {
            PureVmSource::Cache(cache) => {
                calculate_light_hash_with_scratchpad(self.flags, cache.cache(), input, scratchpad.as_mut())
            },
            PureVmSource::Dataset(dataset) => {
                calculate_full_hash_with_scratchpad(self.flags, dataset.dataset(), input, scratchpad.as_mut())
            },
        }
    }
}

/// Safety:
/// - `ptr` comes from `randomx_alloc_cache`.
/// - `ptr` stays valid until `Drop` calls `randomx_release_cache`.
/// - borrowed memory is tied to `&self`.
#[derive(Debug)]
pub(crate) struct NativeCacheHandle {
    ptr: NonNull<randomx_cache>,
}

unsafe impl Send for NativeCacheHandle {}
unsafe impl Sync for NativeCacheHandle {}

impl NativeCacheHandle {
    pub(crate) fn new(flags: RandomXFlag, key: &[u8]) -> Result<Self, RandomXError> {
        let ptr = NonNull::new(unsafe { randomx_alloc_cache(flags.bits()) })
            .ok_or_else(|| RandomXError::CreationError("Could not allocate cache".to_string()))?;

        unsafe {
            randomx_init_cache(ptr.as_ptr(), key.as_ptr().cast::<c_void>(), key.len());
        }

        Ok(Self { ptr })
    }

    pub(crate) fn ptr(&self) -> *mut randomx_cache {
        self.ptr.as_ptr()
    }

    pub(crate) fn memory(&self) -> Result<&[u8], RandomXError> {
        let memory = unsafe { randomx_get_cache_memory(self.ptr()) };
        if memory.is_null() {
            Err(RandomXError::Other("Could not get cache memory".into()))
        } else {
            Ok(unsafe { slice::from_raw_parts(memory.cast::<u8>(), RANDOMX_CACHE_SIZE_BYTES) })
        }
    }
}

impl Drop for NativeCacheHandle {
    fn drop(&mut self) {
        unsafe {
            randomx_release_cache(self.ptr());
        }
    }
}

/// Safety:
/// - `ptr` comes from `randomx_alloc_dataset`.
/// - `cache` keeps the upstream cache alive for the lifetime of the dataset handle.
/// - the dataset memory borrow is tied to `&self`.
#[derive(Debug)]
pub(crate) struct NativeDatasetHandle {
    ptr: NonNull<randomx_dataset>,
    dataset_count: u32,
    #[allow(dead_code)]
    cache: Arc<NativeCacheHandle>,
}

unsafe impl Send for NativeDatasetHandle {}
unsafe impl Sync for NativeDatasetHandle {}

impl NativeDatasetHandle {
    #[allow(clippy::useless_conversion)]
    pub(crate) fn new(flags: RandomXFlag, cache: Arc<NativeCacheHandle>, start: u32) -> Result<Self, RandomXError> {
        let dataset_count = Self::item_count()
            .map_err(|e| RandomXError::CreationError(format!("Could not get dataset count: {e:?}")))?;

        if start >= dataset_count {
            return Err(RandomXError::CreationError(format!(
                "start must be less than item_count: start: {start}, item_count: {dataset_count}",
            )));
        }

        let ptr = NonNull::new(unsafe { randomx_alloc_dataset(flags.bits()) })
            .ok_or_else(|| RandomXError::CreationError("Could not allocate dataset".to_string()))?;

        let remaining_items = dataset_count - start;
        unsafe {
            randomx_init_dataset(
                ptr.as_ptr(),
                cache.ptr(),
                c_ulong::from(start),
                c_ulong::from(remaining_items),
            );
        }

        Ok(Self {
            ptr,
            dataset_count,
            cache,
        })
    }

    pub(crate) fn item_count() -> Result<u32, RandomXError> {
        match unsafe { randomx_dataset_item_count() } {
            0 => Err(RandomXError::Other("Dataset item count was 0".to_string())),
            x => {
                #[cfg(target_os = "windows")]
                return Ok(x);
                #[cfg(not(target_os = "windows"))]
                return Ok(u32::try_from(x)?);
            },
        }
    }

    pub(crate) fn ptr(&self) -> *mut randomx_dataset {
        self.ptr.as_ptr()
    }
    pub(crate) fn memory(&self) -> Result<&[u8], RandomXError> {
        let memory = unsafe { randomx_get_dataset_memory(self.ptr()) };
        if memory.is_null() {
            Err(RandomXError::Other("Could not get dataset memory".into()))
        } else {
            let count = usize::try_from(self.dataset_count)?;
            let len = count
                .checked_mul(RANDOMX_DATASET_ITEM_SIZE)
                .ok_or_else(|| RandomXError::Other("Dataset byte length overflowed usize".to_string()))?;
            Ok(unsafe { slice::from_raw_parts(memory.cast::<u8>(), len) })
        }
    }

    pub(crate) fn item_range(&self, start_item: u32, item_count: u32) -> Result<Vec<u8>, RandomXError> {
        let total_items = usize::try_from(self.dataset_count)?;
        let start_item = usize::try_from(start_item)?;
        let item_count = usize::try_from(item_count)?;

        if start_item > total_items || item_count > total_items.saturating_sub(start_item) {
            return Err(RandomXError::ParameterError(format!(
                "dataset item range is out of bounds: start={start_item}, count={item_count}, total={total_items}",
            )));
        }

        let start = start_item
            .checked_mul(RANDOMX_DATASET_ITEM_SIZE)
            .ok_or_else(|| RandomXError::Other("Dataset range start overflowed usize".to_string()))?;
        let len = item_count
            .checked_mul(RANDOMX_DATASET_ITEM_SIZE)
            .ok_or_else(|| RandomXError::Other("Dataset range length overflowed usize".to_string()))?;

        Ok(self.memory()?[start..start + len].to_vec())
    }
}

impl Drop for NativeDatasetHandle {
    fn drop(&mut self) {
        unsafe {
            randomx_release_dataset(self.ptr());
        }
    }
}

/// Safety:
/// - `ptr` comes from `randomx_create_vm`.
/// - the wrapper keeps linked cache and dataset handles alive.
/// - rebinding goes through explicit setters.
#[derive(Debug)]
pub(crate) struct NativeVmHandle {
    ptr: NonNull<randomx_vm>,
}

unsafe impl Send for NativeVmHandle {}

impl NativeVmHandle {
    pub(crate) fn new(
        flags: RandomXFlag,
        cache: Option<&NativeCacheHandle>,
        dataset: Option<&NativeDatasetHandle>,
    ) -> Result<Self, RandomXError> {
        let cache_ptr = cache.map_or_else(ptr::null_mut, NativeCacheHandle::ptr);
        let dataset_ptr = dataset.map_or_else(ptr::null_mut, NativeDatasetHandle::ptr);
        let ptr = NonNull::new(unsafe { randomx_create_vm(flags.bits(), cache_ptr, dataset_ptr) })
            .ok_or_else(|| RandomXError::CreationError("Failed to allocate VM".to_string()))?;
        Ok(Self { ptr })
    }

    pub(crate) fn set_cache(&mut self, cache: &NativeCacheHandle) {
        unsafe {
            randomx_vm_set_cache(self.ptr.as_ptr(), cache.ptr());
        }
    }

    pub(crate) fn set_dataset(&mut self, dataset: &NativeDatasetHandle) {
        unsafe {
            randomx_vm_set_dataset(self.ptr.as_ptr(), dataset.ptr());
        }
    }

    pub(crate) fn calculate_hash(&self, input: &[u8]) -> [u8; RANDOMX_HASH_SIZE as usize] {
        let mut output = [0u8; RANDOMX_HASH_SIZE as usize];
        unsafe {
            randomx_calculate_hash(
                self.ptr.as_ptr(),
                input.as_ptr().cast::<c_void>(),
                input.len(),
                output.as_mut_ptr().cast::<c_void>(),
            );
        }
        output
    }

    pub(crate) fn calculate_hash_first(&self, input: &[u8]) {
        unsafe {
            randomx_calculate_hash_first(self.ptr.as_ptr(), input.as_ptr().cast::<c_void>(), input.len());
        }
    }

    pub(crate) fn calculate_hash_next(&self, input: &[u8], output: &mut [u8; RANDOMX_HASH_SIZE as usize]) {
        unsafe {
            randomx_calculate_hash_next(
                self.ptr.as_ptr(),
                input.as_ptr().cast::<c_void>(),
                input.len(),
                output.as_mut_ptr().cast::<c_void>(),
            );
        }
    }

    pub(crate) fn calculate_hash_last(&self, output: &mut [u8; RANDOMX_HASH_SIZE as usize]) {
        unsafe {
            randomx_calculate_hash_last(self.ptr.as_ptr(), output.as_mut_ptr().cast::<c_void>());
        }
    }
}

impl Drop for NativeVmHandle {
    fn drop(&mut self) {
        unsafe {
            randomx_destroy_vm(self.ptr.as_ptr());
        }
    }
}
