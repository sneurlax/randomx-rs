use super::cache::PureCache;

pub(crate) type DatasetItem = [u8; crate::RANDOMX_DATASET_ITEM_SIZE];

pub(crate) fn init_dataset_item(_cache: &PureCache, _item_number: u64) -> DatasetItem {
    todo!("pure dataset item generation is not implemented")
}

pub(crate) fn dataset_item_range(_cache: &PureCache, _start_item: u32, _item_count: u32) -> Vec<u8> {
    todo!("pure dataset item range generation is not implemented")
}
