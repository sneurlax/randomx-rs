use crate::RandomXFlag;

pub(crate) const ARGON_MEMORY_KIB: u32 = 262_144;
pub(crate) const ARGON_ITERATIONS: u32 = 3;
pub(crate) const ARGON_LANES: u32 = 1;
pub(crate) const ARGON_SALT: &[u8; 8] = b"RandomX\x03";
pub(crate) const CACHE_ACCESSES: usize = 8;
pub(crate) const SUPERSCALAR_LATENCY: usize = 170;
pub(crate) const CACHE_LINE_SIZE: usize = 64;
pub(crate) const CACHE_SIZE_BYTES: usize = crate::RANDOMX_CACHE_SIZE_BYTES;
pub(crate) const DATASET_BASE_SIZE_BYTES: u64 = 2_147_483_648;
pub(crate) const DATASET_EXTRA_SIZE_BYTES: u64 = 33_554_368;
pub(crate) const PROGRAM_SIZE_V1: usize = 256;
pub(crate) const PROGRAM_SIZE_V2: usize = 384;
pub(crate) const PROGRAM_MAX_SIZE: usize = PROGRAM_SIZE_V2;
pub(crate) const PROGRAM_COUNT: usize = 8;
pub(crate) const PROGRAM_ITERATIONS: usize = 2_048;
pub(crate) const SCRATCHPAD_L3_BYTES: usize = 2_097_152;
pub(crate) const SCRATCHPAD_L2_BYTES: usize = 262_144;
pub(crate) const SCRATCHPAD_L1_BYTES: usize = 16_384;
pub(crate) const BLAKE2_GENERATOR_OUTPUT_BYTES: usize = 64;
pub(crate) const BLAKE2_GENERATOR_SEED_BYTES: usize = 60;
pub(crate) const STORE_L3_CONDITION: u8 = 14;
pub(crate) const JUMP_BITS: u32 = 8;
pub(crate) const JUMP_OFFSET: u32 = 8;
pub(crate) const MANTISSA_BITS: u32 = 52;
pub(crate) const EXPONENT_BITS: u32 = 11;
pub(crate) const EXPONENT_BIAS: u64 = 1023;
pub(crate) const DYNAMIC_EXPONENT_BITS: u32 = 4;
pub(crate) const STATIC_EXPONENT_BITS: u32 = 4;
pub(crate) const CONST_EXPONENT_BITS: u64 = 0x300;
pub(crate) const DYNAMIC_MANTISSA_MASK: u64 = (1u64 << (MANTISSA_BITS + DYNAMIC_EXPONENT_BITS)) - 1;
pub(crate) const REGISTERS_COUNT: usize = 8;
pub(crate) const FLOAT_REGISTER_COUNT: usize = REGISTERS_COUNT / 2;
pub(crate) const REGISTER_NEEDS_DISPLACEMENT: usize = 5;

pub(crate) const fn dataset_extra_items() -> u64 {
    DATASET_EXTRA_SIZE_BYTES / CACHE_LINE_SIZE as u64
}

pub(crate) const fn cache_line_align_mask() -> u32 {
    ((DATASET_BASE_SIZE_BYTES - 1) & !((CACHE_LINE_SIZE as u64) - 1)) as u32
}

pub(crate) const fn scratchpad_l1_mask() -> u32 {
    ((SCRATCHPAD_L1_BYTES / std::mem::size_of::<u64>()) as u32 - 1) * 8
}

pub(crate) const fn scratchpad_l2_mask() -> u32 {
    ((SCRATCHPAD_L2_BYTES / std::mem::size_of::<u64>()) as u32 - 1) * 8
}

pub(crate) const fn scratchpad_l3_mask() -> u32 {
    ((SCRATCHPAD_L3_BYTES / std::mem::size_of::<u64>()) as u32 - 1) * 8
}

pub(crate) const fn scratchpad_l3_mask_64() -> u32 {
    (((SCRATCHPAD_L3_BYTES / 64) as u32) - 1) * 64
}

pub(crate) const fn condition_mask() -> u32 {
    (1 << JUMP_BITS) - 1
}

pub(crate) fn program_size(flags: RandomXFlag) -> usize {
    if flags.contains(RandomXFlag::FLAG_V2) {
        PROGRAM_SIZE_V2
    } else {
        PROGRAM_SIZE_V1
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cache_line_align_mask, condition_mask, dataset_extra_items, program_size, scratchpad_l1_mask,
        scratchpad_l2_mask, scratchpad_l3_mask, scratchpad_l3_mask_64, ARGON_SALT, PROGRAM_SIZE_V1, PROGRAM_SIZE_V2,
    };
    use crate::RandomXFlag;

    #[test]
    fn program_size_tracks_flag_v2() {
        assert_eq!(program_size(RandomXFlag::default()), PROGRAM_SIZE_V1);
        assert_eq!(program_size(RandomXFlag::FLAG_V2), PROGRAM_SIZE_V2);
    }

    #[test]
    fn argon_salt_matches_upstream_v2() {
        assert_eq!(ARGON_SALT, b"RandomX\x03");
    }

    #[test]
    fn dataset_and_alignment_constants_match_upstream_derivations() {
        assert_eq!(dataset_extra_items(), 524_287);
        assert_eq!(cache_line_align_mask(), 0x7fff_ffc0);
        assert_eq!(scratchpad_l1_mask(), 0x3ff8);
        assert_eq!(scratchpad_l2_mask(), 0x3fff8);
        assert_eq!(scratchpad_l3_mask(), 0x1ffff8);
        assert_eq!(scratchpad_l3_mask_64(), 0x1fffc0);
        assert_eq!(condition_mask(), 0xff);
    }
}
