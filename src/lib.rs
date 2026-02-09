// Copyright 2019. The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! # RandomX
//!
//! The `randomx-rs` crate provides bindings to the RandomX proof-of-work (PoW) system.
//!
//! From the [RandomX github repo]:
//!
//! "RandomX is a proof-of-work (PoW) algorithm that is optimized for general-purpose CPUs. RandomX uses random code
//! execution together with several memory-hard techniques to minimize the efficiency advantage of specialized
//! hardware."
//!
//! Read more about how RandomX works in the [design document].
//!
//! [RandomX github repo]: <https://github.com/tevador/RandomX>
//! [design document]: <https://github.com/tevador/RandomX/blob/master/doc/design.md>
mod backend;
mod bindings;
pub mod oracle;
mod pure;
/// Test utilities for fuzzing.
pub mod test_utils;

use std::{num::TryFromIntError, sync::Arc};

pub use backend::RandomXBackend;
use backend::{
    NativeCacheHandle, NativeDatasetHandle, NativeVmHandle, PureCacheHandle, PureDatasetHandle, PureVmHandle,
};
pub use bindings::{RANDOMX_DATASET_ITEM_SIZE, RANDOMX_HASH_SIZE};
use bitflags::bitflags;
use thiserror::Error;

use crate::bindings::randomx_get_flags;

/// The number of bytes in the internal cache buffer returned by `randomx_get_cache_memory`.
pub const RANDOMX_CACHE_SIZE_BYTES: usize = 262_144 * 1024;

bitflags! {
    /// RandomX Flags are used to configure the library.
    pub struct RandomXFlag: u32 {
        /// No flags set. Works on all platforms, but is the slowest.
        const FLAG_DEFAULT      = 0b0000_0000;
        /// Allocate memory in large pages.
        const FLAG_LARGE_PAGES  = 0b0000_0001;
        /// Use hardware accelerated AES.
        const FLAG_HARD_AES     = 0b0000_0010;
        /// Use the full dataset.
        const FLAG_FULL_MEM     = 0b0000_0100;
        /// Use JIT compilation support.
        const FLAG_JIT          = 0b0000_1000;
        /// When combined with FLAG_JIT, the JIT pages are never writable and executable at the
        /// same time.
        const FLAG_SECURE       = 0b0001_0000;
        /// Optimize Argon2 for CPUs with the SSSE3 instruction set.
        const FLAG_ARGON2_SSSE3 = 0b0010_0000;
        /// Optimize Argon2 for CPUs with the AVX2 instruction set.
        const FLAG_ARGON2_AVX2  = 0b0100_0000;
        /// Optimize Argon2 for CPUs without the AVX2 or SSSE3 instruction sets.
        const FLAG_ARGON2       = 0b0110_0000;
        /// Enable the RandomX v2 algorithm.
        const FLAG_V2           = 0b1000_0000;
    }
}

impl RandomXFlag {
    /// Returns the recommended flags to be used.
    ///
    /// Does not include:
    /// * FLAG_LARGE_PAGES
    /// * FLAG_FULL_MEM
    /// * FLAG_SECURE
    ///
    /// The above flags need to be set manually, if required.
    pub fn get_recommended_flags() -> RandomXFlag {
        RandomXFlag {
            bits: unsafe { randomx_get_flags() },
        }
    }
}

impl Default for RandomXFlag {
    /// Default value for RandomXFlag
    fn default() -> RandomXFlag {
        RandomXFlag::FLAG_DEFAULT
    }
}

#[derive(Debug, Clone, Error)]
/// This enum specifies the possible errors that may occur.
pub enum RandomXError {
    #[error("Problem creating the RandomX object: {0}")]
    CreationError(String),
    #[error("Problem with backend selection: {0}")]
    BackendConfigError(String),
    #[error("{backend} backend does not support {capability} yet")]
    BackendUnavailable {
        backend: RandomXBackend,
        capability: &'static str,
    },
    #[error("Problem with configuration flags: {0}")]
    FlagConfigError(String),
    #[error("Problem with parameters supplied: {0}")]
    ParameterError(String),
    #[error("Failed to convert Int to usize")]
    TryFromIntError(#[from] TryFromIntError),
    #[error("Unknown problem running RandomX: {0}")]
    Other(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum RandomXCacheInner {
    Native(Arc<NativeCacheHandle>),
    Pure(Arc<PureCacheHandle>),
}

#[derive(Debug, Clone)]
/// The Cache is used for light verification and Dataset construction.
pub struct RandomXCache {
    backend: RandomXBackend,
    inner: Arc<RandomXCacheInner>,
}

impl RandomXCache {
    /// Creates a cache and initializes it with `key`.
    ///
    /// `flags` is any combination of the following two flags:
    /// * FLAG_LARGE_PAGES
    /// * FLAG_JIT
    ///
    /// and (optionally) one of the following flags (depending on instruction set supported):
    /// * FLAG_ARGON2_SSSE3
    /// * FLAG_ARGON2_AVX2
    ///
    /// `key` is a sequence of u8 used to initialize SuperScalarHash.
    pub fn new(flags: RandomXFlag, key: &[u8]) -> Result<RandomXCache, RandomXError> {
        Self::new_with_backend(RandomXBackend::Native, flags, key)
    }

    /// Creates a cache for the selected backend.
    pub fn new_with_backend(
        backend: RandomXBackend,
        flags: RandomXFlag,
        key: &[u8],
    ) -> Result<RandomXCache, RandomXError> {
        if key.is_empty() {
            return Err(RandomXError::ParameterError("key is empty".to_string()));
        }

        let inner = match backend {
            RandomXBackend::Native => RandomXCacheInner::Native(Arc::new(NativeCacheHandle::new(flags, key)?)),
            RandomXBackend::PureRust => RandomXCacheInner::Pure(Arc::new(PureCacheHandle::new(flags, key)?)),
        };

        Ok(RandomXCache {
            backend,
            inner: Arc::new(inner),
        })
    }

    /// Returns the backend that owns this cache.
    pub fn backend(&self) -> RandomXBackend {
        self.backend
    }

    fn native_handle(&self, operation: &str) -> Result<&Arc<NativeCacheHandle>, RandomXError> {
        match self.inner.as_ref() {
            RandomXCacheInner::Native(handle) => Ok(handle),
            RandomXCacheInner::Pure(_) => Err(RandomXError::BackendConfigError(format!(
                "{operation} requires native cache access, but cache uses {} backend",
                self.backend
            ))),
        }
    }

    fn pure_handle(&self, operation: &str) -> Result<&Arc<PureCacheHandle>, RandomXError> {
        match self.inner.as_ref() {
            RandomXCacheInner::Pure(handle) => Ok(handle),
            RandomXCacheInner::Native(_) => Err(RandomXError::BackendConfigError(format!(
                "{operation} requires pure cache access, but cache uses {} backend",
                self.backend
            ))),
        }
    }

    /// Returns the internal cache memory as a borrowed byte slice.
    pub fn memory(&self) -> Result<&[u8], RandomXError> {
        match self.inner.as_ref() {
            RandomXCacheInner::Native(handle) => handle.memory(),
            RandomXCacheInner::Pure(handle) => Ok(handle.memory()),
        }
    }

    /// Returns a copy of the internal cache memory.
    pub fn get_data(&self) -> Result<Vec<u8>, RandomXError> {
        Ok(self.memory()?.to_vec())
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum RandomXDatasetInner {
    Native(Arc<NativeDatasetHandle>),
    Pure(Arc<PureDatasetHandle>),
}

#[derive(Debug, Clone)]
/// The Dataset is a read-only memory structure that is used during VM program execution.
pub struct RandomXDataset {
    backend: RandomXBackend,
    inner: Arc<RandomXDatasetInner>,
}

impl RandomXDataset {
    /// Creates a new dataset object, allocates memory to the `dataset` object and initializes it.
    ///
    /// `flags` is one of the following:
    /// * FLAG_DEFAULT
    /// * FLAG_LARGE_PAGES
    ///
    /// `cache` is a cache object.
    ///
    /// `start` is the item number where initialization should start, recommended to pass in 0.
    // Conversions may be lossy on Windows or Linux
    #[allow(clippy::useless_conversion)]
    pub fn new(flags: RandomXFlag, cache: RandomXCache, start: u32) -> Result<RandomXDataset, RandomXError> {
        let backend = cache.backend();
        Self::new_with_backend(backend, flags, cache, start)
    }

    /// Creates a dataset for the selected backend.
    pub fn new_with_backend(
        backend: RandomXBackend,
        flags: RandomXFlag,
        cache: RandomXCache,
        start: u32,
    ) -> Result<RandomXDataset, RandomXError> {
        if cache.backend() != backend {
            return Err(RandomXError::BackendConfigError(format!(
                "dataset creation requested {} backend, but cache uses {} backend",
                backend,
                cache.backend()
            )));
        }

        let inner = match backend {
            RandomXBackend::Native => RandomXDatasetInner::Native(Arc::new(NativeDatasetHandle::new(
                flags,
                Arc::clone(cache.native_handle("dataset creation")?),
                start,
            )?)),
            RandomXBackend::PureRust => RandomXDatasetInner::Pure(Arc::new(PureDatasetHandle::new(
                Arc::clone(cache.pure_handle("dataset creation")?),
                start,
            )?)),
        };

        Ok(RandomXDataset {
            backend,
            inner: Arc::new(inner),
        })
    }

    /// Returns the number of items in the `dataset` or an error on failure.
    pub fn count() -> Result<u32, RandomXError> {
        NativeDatasetHandle::item_count()
    }

    /// Returns the backend that owns this dataset.
    pub fn backend(&self) -> RandomXBackend {
        self.backend
    }

    fn native_handle(&self, operation: &str) -> Result<&Arc<NativeDatasetHandle>, RandomXError> {
        match self.inner.as_ref() {
            RandomXDatasetInner::Native(handle) => Ok(handle),
            RandomXDatasetInner::Pure(_) => Err(RandomXError::BackendConfigError(format!(
                "{operation} requires native dataset access, but dataset uses {} backend",
                self.backend
            ))),
        }
    }

    fn pure_handle(&self, operation: &str) -> Result<&Arc<PureDatasetHandle>, RandomXError> {
        match self.inner.as_ref() {
            RandomXDatasetInner::Pure(handle) => Ok(handle),
            RandomXDatasetInner::Native(_) => Err(RandomXError::BackendConfigError(format!(
                "{operation} requires pure dataset access, but dataset uses {} backend",
                self.backend
            ))),
        }
    }

    /// Returns the values of the internal memory buffer of the `dataset` or an error on failure.
    pub fn get_data(&self) -> Result<Vec<u8>, RandomXError> {
        match self.inner.as_ref() {
            RandomXDatasetInner::Native(handle) => Ok(handle.memory()?.to_vec()),
            RandomXDatasetInner::Pure(handle) => Ok(handle.memory().to_vec()),
        }
    }

    /// Returns the internal dataset memory as a borrowed byte slice.
    pub fn memory(&self) -> Result<&[u8], RandomXError> {
        match self.inner.as_ref() {
            RandomXDatasetInner::Native(handle) => handle.memory(),
            RandomXDatasetInner::Pure(handle) => Ok(handle.memory()),
        }
    }

    /// Returns a copy of a selected item range from the dataset.
    pub fn item_range(&self, start_item: u32, item_count: u32) -> Result<Vec<u8>, RandomXError> {
        match self.inner.as_ref() {
            RandomXDatasetInner::Native(handle) => handle.item_range(start_item, item_count),
            RandomXDatasetInner::Pure(handle) => handle.item_range(start_item, item_count),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug)]
enum RandomXVMInner {
    Native(NativeVmHandle),
    Pure(PureVmHandle),
}

#[derive(Debug)]
/// The RandomX Virtual Machine (VM) is a complex instruction set computer that executes generated programs.
pub struct RandomXVM {
    flags: RandomXFlag,
    backend: RandomXBackend,
    inner: RandomXVMInner,
    linked_cache: Option<RandomXCache>,
    linked_dataset: Option<RandomXDataset>,
}

unsafe impl Send for RandomXVM {}

impl RandomXVM {
    /// Creates a new `VM` and initializes it, error on failure.
    ///
    /// `flags` is any combination of the following 5 flags:
    /// * FLAG_LARGE_PAGES
    /// * FLAG_HARD_AES
    /// * FLAG_FULL_MEM
    /// * FLAG_JIT
    /// * FLAG_SECURE
    /// * FLAG_V2
    ///
    /// Or
    ///
    /// * FLAG_DEFAULT
    ///
    /// `cache` is a cache object, optional if FLAG_FULL_MEM is set.
    ///
    /// `dataset` is a dataset object, optional if FLAG_FULL_MEM is not set.
    pub fn new(
        flags: RandomXFlag,
        cache: Option<RandomXCache>,
        dataset: Option<RandomXDataset>,
    ) -> Result<RandomXVM, RandomXError> {
        let backend = infer_vm_backend(cache.as_ref(), dataset.as_ref())?;
        Self::new_with_backend(backend, flags, cache, dataset)
    }

    /// Creates a new VM for the selected backend.
    pub fn new_with_backend(
        backend: RandomXBackend,
        flags: RandomXFlag,
        cache: Option<RandomXCache>,
        dataset: Option<RandomXDataset>,
    ) -> Result<RandomXVM, RandomXError> {
        if let Some(cache_ref) = cache.as_ref() {
            if cache_ref.backend() != backend {
                return Err(RandomXError::BackendConfigError(format!(
                    "VM creation requested {} backend, but cache uses {} backend",
                    backend,
                    cache_ref.backend()
                )));
            }
        }
        if let Some(dataset_ref) = dataset.as_ref() {
            if dataset_ref.backend() != backend {
                return Err(RandomXError::BackendConfigError(format!(
                    "VM creation requested {} backend, but dataset uses {} backend",
                    backend,
                    dataset_ref.backend()
                )));
            }
        }
        let is_full_mem = flags.contains(RandomXFlag::FLAG_FULL_MEM);
        match (cache, dataset) {
            (None, None) => Err(RandomXError::CreationError("Failed to allocate VM".to_string())),
            (None, _) if !is_full_mem => Err(RandomXError::FlagConfigError(
                "No cache and FLAG_FULL_MEM not set".to_string(),
            )),
            (_, None) if is_full_mem => Err(RandomXError::FlagConfigError(
                "No dataset and FLAG_FULL_MEM set".to_string(),
            )),
            (cache, dataset) => {
                let inner = match backend {
                    RandomXBackend::Native => {
                        let cache_handle = cache
                            .as_ref()
                            .map(|cache_ref| cache_ref.native_handle("VM creation"))
                            .transpose()?
                            .map(Arc::clone);
                        let dataset_handle = dataset
                            .as_ref()
                            .map(|dataset_ref| dataset_ref.native_handle("VM creation"))
                            .transpose()?
                            .map(Arc::clone);

                        RandomXVMInner::Native(NativeVmHandle::new(
                            flags,
                            cache_handle.as_deref(),
                            dataset_handle.as_deref(),
                        )?)
                    },
                    RandomXBackend::PureRust => {
                        let cache_handle = cache
                            .as_ref()
                            .map(|cache_ref| cache_ref.pure_handle("VM creation"))
                            .transpose()?
                            .map(Arc::clone);
                        let dataset_handle = dataset
                            .as_ref()
                            .map(|dataset_ref| dataset_ref.pure_handle("VM creation"))
                            .transpose()?
                            .map(Arc::clone);
                        RandomXVMInner::Pure(PureVmHandle::new(flags, cache_handle, dataset_handle)?)
                    },
                };

                Ok(RandomXVM {
                    flags,
                    backend,
                    inner,
                    linked_cache: cache,
                    linked_dataset: dataset,
                })
            },
        }
    }

    /// Returns the backend that owns this VM.
    pub fn backend(&self) -> RandomXBackend {
        self.backend
    }

    /// Re-initializes the `VM` with a new cache that was initialised without
    /// RandomXFlag::FLAG_FULL_MEM.
    pub fn reinit_cache(&mut self, cache: RandomXCache) -> Result<(), RandomXError> {
        if self.flags.contains(RandomXFlag::FLAG_FULL_MEM) {
            Err(RandomXError::FlagConfigError(
                "Cannot reinit cache with FLAG_FULL_MEM set".to_string(),
            ))
        } else if cache.backend() != self.backend {
            Err(RandomXError::BackendConfigError(format!(
                "VM uses {} backend, but cache uses {} backend",
                self.backend,
                cache.backend()
            )))
        } else {
            match &mut self.inner {
                RandomXVMInner::Native(vm) => {
                    let cache_handle = Arc::clone(cache.native_handle("VM cache rebinding")?);
                    vm.set_cache(&cache_handle);
                },
                RandomXVMInner::Pure(vm) => {
                    let cache_handle = Arc::clone(cache.pure_handle("VM cache rebinding")?);
                    vm.set_cache(cache_handle);
                },
            }
            self.linked_cache = Some(cache);
            Ok(())
        }
    }

    /// Re-initializes the `VM` with a new dataset that was initialised with
    /// RandomXFlag::FLAG_FULL_MEM.
    pub fn reinit_dataset(&mut self, dataset: RandomXDataset) -> Result<(), RandomXError> {
        if self.flags.contains(RandomXFlag::FLAG_FULL_MEM) {
            if dataset.backend() != self.backend {
                return Err(RandomXError::BackendConfigError(format!(
                    "VM uses {} backend, but dataset uses {} backend",
                    self.backend,
                    dataset.backend()
                )));
            }
            match &mut self.inner {
                RandomXVMInner::Native(vm) => {
                    let dataset_handle = Arc::clone(dataset.native_handle("VM dataset rebinding")?);
                    vm.set_dataset(&dataset_handle);
                },
                RandomXVMInner::Pure(vm) => {
                    let dataset_handle = Arc::clone(dataset.pure_handle("VM dataset rebinding")?);
                    vm.set_dataset(dataset_handle);
                },
            }
            self.linked_dataset = Some(dataset);
            Ok(())
        } else {
            Err(RandomXError::FlagConfigError(
                "Cannot reinit dataset without FLAG_FULL_MEM set".to_string(),
            ))
        }
    }

    /// Calculates a RandomX hash value and returns it, error on failure.
    ///
    /// `input` is a sequence of u8 to be hashed.
    pub fn calculate_hash(&self, input: &[u8]) -> Result<Vec<u8>, RandomXError> {
        if input.is_empty() {
            return Err(RandomXError::ParameterError("input was empty".to_string()));
        }

        match &self.inner {
            RandomXVMInner::Native(vm) => Ok(vm.calculate_hash(input).to_vec()),
            RandomXVMInner::Pure(vm) => Ok(vm.calculate_hash(input)?.to_vec()),
        }
    }

    /// Calculates hashes from a set of inputs.
    ///
    /// `input` is an array of a sequence of u8 to be hashed.
    #[allow(clippy::needless_range_loop)] // Range loop is not only for indexing `input`
    pub fn calculate_hash_set(&self, input: &[&[u8]]) -> Result<Vec<Vec<u8>>, RandomXError> {
        if input.is_empty() {
            return Err(RandomXError::ParameterError("input was empty".to_string()));
        }

        if input.len() == 1 {
            return Ok(vec![self.calculate_hash(input[0])?]);
        }

        match &self.inner {
            RandomXVMInner::Native(vm) => {
                let mut result = Vec::with_capacity(input.len());

                for (index, current) in input.iter().enumerate() {
                    if current.is_empty() {
                        if index > 0 {
                            let mut completed = [0u8; RANDOMX_HASH_SIZE as usize];
                            vm.calculate_hash_last(&mut completed);
                        }
                        return Err(RandomXError::ParameterError("input was empty".to_string()));
                    }

                    if index == 0 {
                        vm.calculate_hash_first(current);
                    } else {
                        let mut output = [0u8; RANDOMX_HASH_SIZE as usize];
                        vm.calculate_hash_next(current, &mut output);
                        result.push(output.to_vec());
                    }
                }

                let mut output = [0u8; RANDOMX_HASH_SIZE as usize];
                vm.calculate_hash_last(&mut output);
                result.push(output.to_vec());
                Ok(result)
            },
            RandomXVMInner::Pure(_) => {
                let mut result = Vec::with_capacity(input.len());
                for current in input {
                    result.push(self.calculate_hash(current)?);
                }
                Ok(result)
            },
        }
    }
}

fn infer_vm_backend(
    cache: Option<&RandomXCache>,
    dataset: Option<&RandomXDataset>,
) -> Result<RandomXBackend, RandomXError> {
    match (cache, dataset) {
        (Some(cache), Some(dataset)) if cache.backend() != dataset.backend() => {
            Err(RandomXError::BackendConfigError(format!(
                "cache uses {} backend, but dataset uses {} backend",
                cache.backend(),
                dataset.backend()
            )))
        },
        (Some(cache), _) => Ok(cache.backend()),
        (_, Some(dataset)) => Ok(dataset.backend()),
        (None, None) => Ok(RandomXBackend::Native),
    }
}

#[cfg(test)]
mod tests {
    use std::convert::{TryFrom, TryInto};

    use super::{RandomXCacheInner, RandomXVMInner};
    use crate::{
        oracle::{native_cache_bytes, native_dataset_item_range, native_hash, DatasetItemRange, RandomXOracleMode},
        RandomXBackend, RandomXCache, RandomXDataset, RandomXError, RandomXFlag, RandomXVM, RANDOMX_CACHE_SIZE_BYTES,
        RANDOMX_DATASET_ITEM_SIZE,
    };

    fn pure_cache_dataset_range(cache: &RandomXCache, start_item: u32, item_count: u32) -> Vec<u8> {
        match cache.inner.as_ref() {
            RandomXCacheInner::Pure(handle) => handle.dataset_item_range(start_item, item_count),
            RandomXCacheInner::Native(_) => panic!("expected pure cache"),
        }
    }

    #[test]
    fn lib_alloc_cache() {
        let flags = RandomXFlag::default();
        let key = "Key";
        let cache = RandomXCache::new(flags, key.as_bytes()).expect("Failed to allocate cache");
        drop(cache);
    }

    #[test]
    fn lib_alloc_dataset() {
        let flags = RandomXFlag::default();
        let key = "Key";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset = RandomXDataset::new(flags, cache.clone(), 0).expect("Failed to allocate dataset");
        drop(dataset);
        drop(cache);
    }

    #[test]
    fn lib_alloc_vm() {
        let flags = RandomXFlag::default();
        let key = "Key";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let mut vm = RandomXVM::new(flags, Some(cache.clone()), None).expect("Failed to allocate VM");
        drop(vm);
        let dataset = RandomXDataset::new(flags, cache.clone(), 0).unwrap();
        vm = RandomXVM::new(flags, Some(cache.clone()), Some(dataset.clone())).expect("Failed to allocate VM");
        drop(dataset);
        drop(cache);
        drop(vm);
    }

    #[test]
    fn lib_dataset_memory() {
        let flags = RandomXFlag::default();
        let key = "Key";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset = RandomXDataset::new(flags, cache.clone(), 0).unwrap();
        let memory = dataset.get_data().unwrap_or_else(|_| std::vec::Vec::new());
        assert!(!memory.is_empty(), "Failed to get dataset memory");
        assert_eq!(
            dataset.memory().unwrap().len(),
            usize::try_from(RandomXDataset::count().unwrap()).unwrap() * RANDOMX_DATASET_ITEM_SIZE
        );
        let vec = vec![0u8; memory.len()];
        assert_ne!(memory, vec);
        drop(dataset);
        drop(cache);
    }

    #[test]
    fn lib_cache_memory() {
        let flags = RandomXFlag::default();
        let key = "test key 000";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let memory = cache.memory().unwrap();

        assert_eq!(memory.len(), RANDOMX_CACHE_SIZE_BYTES);
        assert_eq!(u64::from_ne_bytes(memory[0..8].try_into().unwrap()), 0x191e0e1d23c02186);
        assert_eq!(
            u64::from_ne_bytes(memory[1568413 * 8..1568413 * 8 + 8].try_into().unwrap()),
            0xf1b62fe6210bf8b1
        );
        assert_eq!(
            u64::from_ne_bytes(memory[33554431 * 8..33554431 * 8 + 8].try_into().unwrap()),
            0x1f47f056d05cd99b
        );
        assert_eq!(cache.get_data().unwrap(), memory);
    }

    #[test]
    fn backend_selection_stays_native_by_default() {
        let flags = RandomXFlag::get_recommended_flags();
        let key = b"Key";
        let default_cache = RandomXCache::new(flags, key).unwrap();
        let explicit_cache = RandomXCache::new_with_backend(RandomXBackend::Native, flags, key).unwrap();

        assert_eq!(default_cache.backend(), RandomXBackend::Native);
        assert_eq!(explicit_cache.backend(), RandomXBackend::Native);
        assert_eq!(default_cache.get_data().unwrap(), explicit_cache.get_data().unwrap());

        let default_vm = RandomXVM::new(flags, Some(default_cache.clone()), None).unwrap();
        let explicit_vm =
            RandomXVM::new_with_backend(RandomXBackend::Native, flags, Some(explicit_cache), None).unwrap();

        assert_eq!(default_vm.backend(), RandomXBackend::Native);
        assert_eq!(
            default_vm.calculate_hash(b"Input").unwrap(),
            explicit_vm.calculate_hash(b"Input").unwrap()
        );
    }

    #[test]
    fn pure_rust_light_backend_matches_oracles() {
        let key = b"test key 000";
        let inputs = [b"This is a test".as_slice(), b"This is a second test".as_slice(), b"v2-ready input".as_slice()];

        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
            assert_eq!(cache.backend(), RandomXBackend::PureRust);
            assert!(matches!(cache.inner.as_ref(), RandomXCacheInner::Pure(_)));
            assert_eq!(cache.get_data().unwrap(), native_cache_bytes(flags, key).unwrap());

            let start = RandomXDataset::count().unwrap() - 4;
            assert_eq!(
                pure_cache_dataset_range(&cache, start, 2),
                native_dataset_item_range(flags, key, DatasetItemRange::new(start, 2)).unwrap()
            );

            let mut vm = RandomXVM::new_with_backend(RandomXBackend::PureRust, flags, Some(cache.clone()), None).unwrap();
            assert_eq!(vm.backend(), RandomXBackend::PureRust);
            assert!(matches!(vm.inner, RandomXVMInner::Pure(_)));

            for input in inputs {
                assert_eq!(
                    vm.calculate_hash(input).unwrap(),
                    native_hash(flags, key, input, RandomXOracleMode::Light).unwrap()
                );
            }

            let hash_set = vm.calculate_hash_set(&inputs).unwrap();
            let expected = inputs
                .iter()
                .map(|input| native_hash(flags, key, input, RandomXOracleMode::Light).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(hash_set, expected);

            let replacement_cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
            vm.reinit_cache(replacement_cache).unwrap();
            assert_eq!(
                vm.calculate_hash(inputs[0]).unwrap(),
                native_hash(flags, key, inputs[0], RandomXOracleMode::Light).unwrap()
            );
        }
    }

    #[test]
    fn pure_rust_light_mode_matches_upstream_vectors() {
        let legacy_vectors = [
            (
                b"test key 000".as_slice(),
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"test key 000".as_slice(),
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
            (
                b"test key 001".as_slice(),
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
            ),
        ];
        let v2_vectors = [
            (
                b"test key 000".as_slice(),
                b"This is a test".as_slice(),
                "22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f",
            ),
            (
                b"test key 000".as_slice(),
                b"Lorem ipsum dolor sit amet".as_slice(),
                "9e2c772c12fd48f93c14c97fdc89d556264d9100597023f44d9163e279012ecf",
            ),
            (
                b"test key 001".as_slice(),
                hex::decode("0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416")
                    .unwrap()
                    .leak(),
                "c8e92c5f7c1946fecf06bc382b92e3111da38ee3e6a5ad90704e1a9d8aaf6e76",
            ),
        ];

        for (flags, vectors) in [
            (RandomXFlag::get_recommended_flags(), legacy_vectors.as_slice()),
            (
                RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2,
                v2_vectors.as_slice(),
            ),
        ] {
            for (key, input, expected) in vectors {
                let cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
                let vm = RandomXVM::new_with_backend(RandomXBackend::PureRust, flags, Some(cache), None).unwrap();
                assert_eq!(vm.calculate_hash(input).unwrap(), hex::decode(expected).unwrap());
            }
        }
    }

    #[test]
    #[ignore = "expensive full dataset parity check"]
    fn pure_rust_full_memory_backend_matches_oracles() {
        let key = b"test key 000";
        let inputs = [b"This is a test".as_slice(), b"dataset-backed pure hash".as_slice()];

        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let pure_cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
            let pure_dataset =
                RandomXDataset::new_with_backend(RandomXBackend::PureRust, flags, pure_cache.clone(), 0).unwrap();
            let full_flags = flags | RandomXFlag::FLAG_FULL_MEM;
            let start = RandomXDataset::count().unwrap() - 4;

            assert_eq!(pure_dataset.backend(), RandomXBackend::PureRust);
            assert_eq!(
                pure_dataset.item_range(start, 2).unwrap(),
                native_dataset_item_range(flags, key, DatasetItemRange::new(start, 2)).unwrap()
            );

            let mut full_vm =
                RandomXVM::new_with_backend(RandomXBackend::PureRust, full_flags, None, Some(pure_dataset.clone()))
                    .unwrap();
            assert_eq!(full_vm.backend(), RandomXBackend::PureRust);

            for input in inputs {
                assert_eq!(
                    full_vm.calculate_hash(input).unwrap(),
                    native_hash(full_flags, key, input, RandomXOracleMode::FullMemory).unwrap()
                );
            }

            let replacement_cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
            let replacement_dataset =
                RandomXDataset::new_with_backend(RandomXBackend::PureRust, flags, replacement_cache, 0).unwrap();
            full_vm.reinit_dataset(replacement_dataset).unwrap();

            let light_vm =
                RandomXVM::new_with_backend(RandomXBackend::PureRust, flags, Some(pure_cache.clone()), None).unwrap();
            assert_eq!(full_vm.calculate_hash(inputs[0]).unwrap(), light_vm.calculate_hash(inputs[0]).unwrap());
        }
    }

    #[test]
    fn pure_rust_full_memory_paths_validate_inputs() {
        let start = RandomXDataset::count().unwrap() - 1;

        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let full_flags = flags | RandomXFlag::FLAG_FULL_MEM;
            let pure_cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, b"Key").unwrap();
            let native_cache = RandomXCache::new(flags, b"Key").unwrap();

            assert!(matches!(
                RandomXDataset::new_with_backend(RandomXBackend::PureRust, flags, native_cache, 0).unwrap_err(),
                RandomXError::BackendConfigError(_)
            ));
            assert!(matches!(
                RandomXVM::new_with_backend(RandomXBackend::PureRust, full_flags, Some(pure_cache.clone()), None)
                    .unwrap_err(),
                RandomXError::FlagConfigError(_)
            ));

            let native_dataset = RandomXDataset::new(flags, RandomXCache::new(flags, b"Key").unwrap(), start).unwrap();

            assert!(matches!(
                RandomXVM::new_with_backend(
                    RandomXBackend::PureRust,
                    full_flags,
                    Some(pure_cache.clone()),
                    Some(native_dataset),
                )
                .unwrap_err(),
                RandomXError::BackendConfigError(_)
            ));

            let sliced_dataset =
                RandomXDataset::new_with_backend(RandomXBackend::PureRust, flags, pure_cache.clone(), start).unwrap();
            let vm = RandomXVM::new_with_backend(
                RandomXBackend::PureRust,
                full_flags,
                None,
                Some(sliced_dataset.clone()),
            )
            .unwrap();

            assert!(matches!(sliced_dataset.memory(), Ok(memory) if !memory.is_empty()));
            assert_eq!(vm.backend(), RandomXBackend::PureRust);
            assert_eq!(
                sliced_dataset.item_range(start, 1).unwrap(),
                native_dataset_item_range(flags, b"Key", DatasetItemRange::new(start, 1)).unwrap()
            );
        }
    }

    #[test]
    fn native_oracle_helpers_match_wrapper_paths() {
        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2;
        let key = b"test key 000";
        let input = b"This is a test";

        let cache = RandomXCache::new(flags, key).unwrap();
        assert_eq!(cache.get_data().unwrap(), native_cache_bytes(flags, key).unwrap());

        let dataset = RandomXDataset::new(flags, cache.clone(), 0).unwrap();
        assert_eq!(
            dataset.item_range(0, 2).unwrap(),
            native_dataset_item_range(flags, key, DatasetItemRange::new(0, 2)).unwrap()
        );

        let vm = RandomXVM::new(flags, Some(cache), None).unwrap();
        assert_eq!(
            vm.calculate_hash(input).unwrap(),
            native_hash(flags, key, input, RandomXOracleMode::Light).unwrap()
        );
    }

    #[test]
    fn pure_rust_dataset_ranges_match_native_backend_for_both_modes() {
        let tail_start = RandomXDataset::count().unwrap() - 4;
        let ranges = [(0u32, 1u32), (7u32, 2u32), (tail_start, 2u32)];

        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let key = b"test key 000";
            let pure_cache = RandomXCache::new_with_backend(RandomXBackend::PureRust, flags, key).unwrap();
            let native_cache = RandomXCache::new(flags, key).unwrap();
            let pure_dataset =
                RandomXDataset::new_with_backend(RandomXBackend::PureRust, flags, pure_cache.clone(), 0).unwrap();
            let native_dataset = RandomXDataset::new(flags, native_cache, 0).unwrap();

            for (start, count) in ranges {
                assert_eq!(pure_dataset.item_range(start, count).unwrap(), native_dataset.item_range(start, count).unwrap());
            }
        }
    }

    #[test]
    fn lib_calculate_hash() {
        let flags = RandomXFlag::get_recommended_flags();
        let flags2 = flags | RandomXFlag::FLAG_FULL_MEM;
        let key = "Key";
        let input = "Input";
        let cache1 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let mut vm1 = RandomXVM::new(flags, Some(cache1.clone()), None).unwrap();
        let hash1 = vm1.calculate_hash(input.as_bytes()).expect("no data");
        let vec = vec![0u8; hash1.len()];
        assert_ne!(hash1, vec);
        let reinit_cache = vm1.reinit_cache(cache1.clone());
        assert!(reinit_cache.is_ok());
        let hash2 = vm1.calculate_hash(input.as_bytes()).expect("no data");
        assert_ne!(hash2, vec);
        assert_eq!(hash1, hash2);

        let cache2 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let vm2 = RandomXVM::new(flags, Some(cache2.clone()), None).unwrap();
        let hash3 = vm2.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(hash2, hash3);

        let cache3 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset3 = RandomXDataset::new(flags, cache3.clone(), 0).unwrap();
        let mut vm3 = RandomXVM::new(flags2, None, Some(dataset3.clone())).unwrap();
        let hash4 = vm3.calculate_hash(input.as_bytes()).expect("no data");
        assert_ne!(hash3, vec);
        let reinit_dataset = vm3.reinit_dataset(dataset3.clone());
        assert!(reinit_dataset.is_ok());
        let hash5 = vm3.calculate_hash(input.as_bytes()).expect("no data");
        assert_ne!(hash4, vec);
        assert_eq!(hash4, hash5);

        let cache4 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset4 = RandomXDataset::new(flags, cache4.clone(), 0).unwrap();
        let vm4 = RandomXVM::new(flags2, Some(cache4), Some(dataset4.clone())).unwrap();
        let hash6 = vm3.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(hash5, hash6);

        drop(dataset3);
        drop(dataset4);
        drop(cache1);
        drop(cache2);
        drop(cache3);
        drop(vm1);
        drop(vm2);
        drop(vm3);
        drop(vm4);
    }

    #[test]
    fn lib_calculate_hash_set() {
        let flags = RandomXFlag::default();
        let key = "Key";
        let inputs = vec!["Input".as_bytes(), "Input 2".as_bytes(), "Inputs 3".as_bytes()];
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let vm = RandomXVM::new(flags, Some(cache.clone()), None).unwrap();
        let hashes = vm.calculate_hash_set(inputs.as_slice()).expect("no data");
        assert_eq!(inputs.len(), hashes.len());
        let mut prev_hash = Vec::new();
        for (i, hash) in hashes.into_iter().enumerate() {
            let vec = vec![0u8; hash.len()];
            assert_ne!(hash, vec);
            assert_ne!(hash, prev_hash);
            let compare = vm.calculate_hash(inputs[i]).unwrap(); // sanity check
            assert_eq!(hash, compare);
            prev_hash = hash;
        }
        drop(cache);
        drop(vm);
    }

    #[test]
    fn lib_calculate_hash_is_consistent() {
        let flags = RandomXFlag::get_recommended_flags();
        let key = "Key";
        let input = "Input";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset = RandomXDataset::new(flags, cache.clone(), 0).unwrap();
        let vm = RandomXVM::new(flags, Some(cache.clone()), Some(dataset.clone())).unwrap();
        let hash = vm.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(
            hash,
            [
                114, 81, 192, 5, 165, 242, 107, 100, 184, 77, 37, 129, 52, 203, 217, 227, 65, 83, 215, 213, 59, 71, 32,
                172, 253, 155, 204, 111, 183, 213, 157, 155
            ]
        );
        drop(vm);
        drop(dataset);
        drop(cache);

        let cache1 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset1 = RandomXDataset::new(flags, cache1.clone(), 0).unwrap();
        let vm1 = RandomXVM::new(flags, Some(cache1.clone()), Some(dataset1.clone())).unwrap();
        let hash1 = vm1.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(
            hash1,
            [
                114, 81, 192, 5, 165, 242, 107, 100, 184, 77, 37, 129, 52, 203, 217, 227, 65, 83, 215, 213, 59, 71, 32,
                172, 253, 155, 204, 111, 183, 213, 157, 155
            ]
        );
        drop(vm1);
        drop(dataset1);
        drop(cache1);
    }

    #[test]
    fn lib_check_cache_and_dataset_lifetimes() {
        let flags = RandomXFlag::get_recommended_flags();
        let key = "Key";
        let input = "Input";
        let cache = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset = RandomXDataset::new(flags, cache.clone(), 0).unwrap();
        let vm = RandomXVM::new(flags, Some(cache.clone()), Some(dataset.clone())).unwrap();
        drop(dataset);
        drop(cache);
        let hash = vm.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(
            hash,
            [
                114, 81, 192, 5, 165, 242, 107, 100, 184, 77, 37, 129, 52, 203, 217, 227, 65, 83, 215, 213, 59, 71, 32,
                172, 253, 155, 204, 111, 183, 213, 157, 155
            ]
        );
        drop(vm);

        let cache1 = RandomXCache::new(flags, key.as_bytes()).unwrap();
        let dataset1 = RandomXDataset::new(flags, cache1.clone(), 0).unwrap();
        let vm1 = RandomXVM::new(flags, Some(cache1.clone()), Some(dataset1.clone())).unwrap();
        drop(dataset1);
        drop(cache1);
        let hash1 = vm1.calculate_hash(input.as_bytes()).expect("no data");
        assert_eq!(
            hash1,
            [
                114, 81, 192, 5, 165, 242, 107, 100, 184, 77, 37, 129, 52, 203, 217, 227, 65, 83, 215, 213, 59, 71, 32,
                172, 253, 155, 204, 111, 183, 213, 157, 155
            ]
        );
        drop(vm1);
    }

    #[test]
    fn randomx_hash_fast_vs_light() {
        let input = b"input";
        let key = b"key";

        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_FULL_MEM;
        let cache = RandomXCache::new(flags, key).unwrap();
        let dataset = RandomXDataset::new(flags, cache, 0).unwrap();
        let fast_vm = RandomXVM::new(flags, None, Some(dataset)).unwrap();

        let flags = RandomXFlag::get_recommended_flags();
        let cache = RandomXCache::new(flags, key).unwrap();
        let light_vm = RandomXVM::new(flags, Some(cache), None).unwrap();

        let fast = fast_vm.calculate_hash(input).unwrap();
        let light = light_vm.calculate_hash(input).unwrap();
        assert_eq!(fast, light);
    }

    #[test]
    fn test_vectors_fast_mode() {
        // test vectors from https://github.com/tevador/RandomX/blob/040f4500a6e79d54d84a668013a94507045e786f/src/tests/tests.cpp#L963-L979
        let key = b"test key 000";
        let vectors = [
            (
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
            (
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
            ),
        ];

        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_FULL_MEM;
        let cache = RandomXCache::new(flags, key).unwrap();
        let dataset = RandomXDataset::new(flags, cache, 0).unwrap();
        let vm = RandomXVM::new(flags, None, Some(dataset)).unwrap();

        for (input, expected) in vectors {
            let hash = vm.calculate_hash(input).unwrap();
            assert_eq!(hex::decode(expected).unwrap(), hash);
        }
    }

    #[test]
    fn test_vectors_fast_mode_v2() {
        let key = b"test key 000";
        let vectors = [
            (
                b"This is a test".as_slice(),
                "22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f",
            ),
            (
                b"Lorem ipsum dolor sit amet".as_slice(),
                "9e2c772c12fd48f93c14c97fdc89d556264d9100597023f44d9163e279012ecf",
            ),
            (
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "4d6b063a1a603751d525f18a171336a4002f2f06df6c17e4b25fe17e17796e42",
            ),
        ];

        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_FULL_MEM | RandomXFlag::FLAG_V2;
        let cache = RandomXCache::new(flags, key).unwrap();
        let dataset = RandomXDataset::new(flags, cache, 0).unwrap();
        let vm = RandomXVM::new(flags, None, Some(dataset)).unwrap();

        for (input, expected) in vectors {
            let hash = vm.calculate_hash(input).unwrap();
            assert_eq!(hex::decode(expected).unwrap(), hash);
        }
    }

    #[test]
    fn test_vectors_light_mode() {
        // test vectors from https://github.com/tevador/RandomX/blob/040f4500a6e79d54d84a668013a94507045e786f/src/tests/tests.cpp#L963-L985
        let vectors = [
            (
                b"test key 000",
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"test key 000",
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
            (
                b"test key 000",
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
            ),
            (
                b"test key 001",
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
            ),
        ];

        let flags = RandomXFlag::get_recommended_flags();
        for (key, input, expected) in vectors {
            let cache = RandomXCache::new(flags, key).unwrap();
            let vm = RandomXVM::new(flags, Some(cache), None).unwrap();
            let hash = vm.calculate_hash(input).unwrap();
            assert_eq!(hex::decode(expected).unwrap(), hash);
        }
    }

    #[test]
    fn test_vectors_light_mode_v2() {
        let vectors = [
            (
                b"test key 000",
                b"This is a test".as_slice(),
                "22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f",
            ),
            (
                b"test key 000",
                b"Lorem ipsum dolor sit amet".as_slice(),
                "9e2c772c12fd48f93c14c97fdc89d556264d9100597023f44d9163e279012ecf",
            ),
            (
                b"test key 000",
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "4d6b063a1a603751d525f18a171336a4002f2f06df6c17e4b25fe17e17796e42",
            ),
            (
                b"test key 001",
                b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
                "97024134686ce27d362ea8d86d8ef16483ac272abdabd46ef13359400777fe5e",
            ),
            (
                b"test key 001",
                hex::decode("0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416")
                    .unwrap()
                    .leak(),
                "c8e92c5f7c1946fecf06bc382b92e3111da38ee3e6a5ad90704e1a9d8aaf6e76",
            ),
        ];

        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2;
        for (key, input, expected) in vectors {
            let cache = RandomXCache::new(flags, key).unwrap();
            let vm = RandomXVM::new(flags, Some(cache), None).unwrap();
            let hash = vm.calculate_hash(input).unwrap();
            assert_eq!(hex::decode(expected).unwrap(), hash);
        }
    }

    #[test]
    fn randomx_hash_set_v2_matches_single_hashes() {
        let flags = RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_V2;
        let key = b"test key 000";
        let inputs = vec![
            b"This is a test".as_slice(),
            b"Lorem ipsum dolor sit amet".as_slice(),
            b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua".as_slice(),
        ];

        let cache = RandomXCache::new(flags, key).unwrap();
        let vm = RandomXVM::new(flags, Some(cache), None).unwrap();
        let hashes = vm.calculate_hash_set(inputs.as_slice()).unwrap();

        assert_eq!(hashes.len(), inputs.len());
        for (input, hash) in inputs.into_iter().zip(hashes.into_iter()) {
            assert_eq!(hash, vm.calculate_hash(input).unwrap());
        }
    }
}
