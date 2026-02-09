use std::convert::TryInto;

use blake2::{
    digest::{Update, VariableOutput},
    Blake2b512, Blake2bVar, Digest,
};

use crate::{RandomXError, RandomXFlag, RANDOMX_HASH_SIZE};

use super::{
    aes::{fill_aes_1r_x4, fill_aes_4r_x4, hash_aes_1r_x4, soft_aesdec, soft_aesenc},
    bytecode::CompiledProgram,
    cache::PureCache,
    dataset::PureDataset,
    config::{
        cache_line_align_mask, dataset_extra_items, scratchpad_l3_mask_64, CACHE_LINE_SIZE, CONST_EXPONENT_BITS,
        EXPONENT_BIAS, EXPONENT_BITS, FLOAT_REGISTER_COUNT, MANTISSA_BITS, PROGRAM_COUNT, PROGRAM_ITERATIONS,
        SCRATCHPAD_L3_BYTES,
    },
    program::{Program, ProgramConfiguration},
    registers::{
        capture_float_state, cvt_packed_int_vec_f128, mask_register_exponent_mantissa, reset_float_state,
        restore_float_state, NativeRegisterFile, PackedFpuRegister, Vec128,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct VmInitialization {
    pub(crate) a: [PackedFpuRegister; FLOAT_REGISTER_COUNT],
    pub(crate) mem_ma: u32,
    pub(crate) mem_mx: u32,
    pub(crate) dataset_offset: u64,
    pub(crate) config: ProgramConfiguration,
}

fn small_positive_float_bits(entropy: u64) -> u64 {
    let exponent = ((entropy >> 59) + EXPONENT_BIAS) & ((1u64 << EXPONENT_BITS) - 1);
    let mantissa_mask = (1u64 << MANTISSA_BITS) - 1;
    (exponent << MANTISSA_BITS) | (entropy & mantissa_mask)
}

fn static_exponent(entropy: u64) -> u64 {
    let exponent = CONST_EXPONENT_BITS | ((entropy >> (64 - super::config::STATIC_EXPONENT_BITS)) << 4);
    exponent << MANTISSA_BITS
}

fn float_mask(entropy: u64) -> u64 {
    let mask_22bit = (1u64 << 22) - 1;
    (entropy & mask_22bit) | static_exponent(entropy)
}

impl VmInitialization {
    pub(crate) fn from_program(program: &Program) -> Self {
        let mut address_registers = program.entropy(12);

        Self {
            a: [
                PackedFpuRegister {
                    lo: small_positive_float_bits(program.entropy(0)),
                    hi: small_positive_float_bits(program.entropy(1)),
                },
                PackedFpuRegister {
                    lo: small_positive_float_bits(program.entropy(2)),
                    hi: small_positive_float_bits(program.entropy(3)),
                },
                PackedFpuRegister {
                    lo: small_positive_float_bits(program.entropy(4)),
                    hi: small_positive_float_bits(program.entropy(5)),
                },
                PackedFpuRegister {
                    lo: small_positive_float_bits(program.entropy(6)),
                    hi: small_positive_float_bits(program.entropy(7)),
                },
            ],
            mem_ma: (program.entropy(8) as u32) & cache_line_align_mask(),
            mem_mx: program.entropy(10) as u32,
            dataset_offset: (program.entropy(13) % (dataset_extra_items() + 1)) * CACHE_LINE_SIZE as u64,
            config: ProgramConfiguration {
                read_reg0: (address_registers & 1) as u32,
                read_reg1: {
                    address_registers >>= 1;
                    2 + (address_registers & 1) as u32
                },
                read_reg2: {
                    address_registers >>= 1;
                    4 + (address_registers & 1) as u32
                },
                read_reg3: {
                    address_registers >>= 1;
                    6 + (address_registers & 1) as u32
                },
                e_mask: [float_mask(program.entropy(14)), float_mask(program.entropy(15))],
            },
        }
    }
}

#[derive(Clone, Copy)]
enum DatasetSource<'a> {
    Cache(&'a PureCache),
    Dataset(&'a PureDataset),
}

pub(crate) fn calculate_light_hash(
    flags: RandomXFlag,
    cache: &PureCache,
    input: &[u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    let mut scratchpad = allocate_scratchpad();
    calculate_light_hash_with_scratchpad(flags, cache, input, scratchpad.as_mut())
}

pub(crate) fn calculate_full_hash(
    flags: RandomXFlag,
    dataset: &PureDataset,
    input: &[u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    let mut scratchpad = allocate_scratchpad();
    calculate_full_hash_with_scratchpad(flags, dataset, input, scratchpad.as_mut())
}

pub(crate) fn calculate_light_hash_with_scratchpad(
    flags: RandomXFlag,
    cache: &PureCache,
    input: &[u8],
    scratchpad: &mut [u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    calculate_hash(flags, DatasetSource::Cache(cache), input, scratchpad)
}

pub(crate) fn calculate_full_hash_with_scratchpad(
    flags: RandomXFlag,
    dataset: &PureDataset,
    input: &[u8],
    scratchpad: &mut [u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    calculate_hash(flags, DatasetSource::Dataset(dataset), input, scratchpad)
}

pub(crate) fn allocate_scratchpad() -> Box<[u8]> {
    vec![0u8; SCRATCHPAD_L3_BYTES].into_boxed_slice()
}

fn calculate_hash(
    flags: RandomXFlag,
    source: DatasetSource<'_>,
    input: &[u8],
    scratchpad: &mut [u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    if input.is_empty() {
        return Err(RandomXError::ParameterError("input was empty".to_string()));
    }
    if scratchpad.len() != SCRATCHPAD_L3_BYTES {
        return Err(RandomXError::Other(format!(
            "scratchpad size mismatch: expected {SCRATCHPAD_L3_BYTES} bytes, got {}",
            scratchpad.len()
        )));
    }
    if flags.contains(RandomXFlag::FLAG_FULL_MEM) && !matches!(source, DatasetSource::Dataset(_)) {
        return Err(RandomXError::BackendConfigError(
            "pure full-memory hashing requires a materialized dataset".to_string(),
        ));
    }
    if !flags.contains(RandomXFlag::FLAG_FULL_MEM) && !matches!(source, DatasetSource::Cache(_)) {
        return Err(RandomXError::BackendConfigError(
            "pure light-mode hashing requires a cache-backed VM".to_string(),
        ));
    }

    let saved_state = capture_float_state();
    let result = calculate_hash_inner(flags, source, input, scratchpad);
    restore_float_state(saved_state);
    result
}

fn calculate_hash_inner(
    flags: RandomXFlag,
    source: DatasetSource<'_>,
    input: &[u8],
    scratchpad: &mut [u8],
) -> Result<[u8; RANDOMX_HASH_SIZE as usize], RandomXError> {
    let mut temp_hash = blake2b_hash::<64>(input);
    fill_aes_1r_x4(&mut temp_hash, scratchpad);
    reset_float_state();

    for _chain in 0..PROGRAM_COUNT - 1 {
        let registers = execute_program(flags, source, scratchpad, &temp_hash)?;
        temp_hash = blake2b_hash::<64>(&registers.serialized_with_a(pack_a_registers(&registers.a)));
    }

    let registers = execute_program(flags, source, scratchpad, &temp_hash)?;
    let mut final_a_bytes = [0u8; 64];
    hash_aes_1r_x4(&scratchpad, &mut final_a_bytes);
    Ok(blake2b_hash::<{ RANDOMX_HASH_SIZE as usize }>(
        &registers.serialized_with_a(pack_bytes_as_fpu_registers(&final_a_bytes)),
    ))
}

fn execute_program(
    flags: RandomXFlag,
    source: DatasetSource<'_>,
    scratchpad: &mut [u8],
    seed: &[u8; 64],
) -> Result<NativeRegisterFile, RandomXError> {
    let mut program = Program::default();
    fill_aes_4r_x4(seed, program.as_bytes_mut());
    let initialization = VmInitialization::from_program(&program);
    let mut registers = NativeRegisterFile::default();
    for (target, packed) in registers.a.iter_mut().zip(initialization.a) {
        *target = packed.vec();
    }

    let compiled = CompiledProgram::compile(&program, flags);
    let mut config = initialization.config;
    let mut mem_ma = initialization.mem_ma;
    let mut mem_mx = initialization.mem_mx;
    let mut sp_addr0 = mem_mx;
    let mut sp_addr1 = mem_ma;

    for _ in 0..PROGRAM_ITERATIONS {
        let sp_mix = registers.r[config.read_reg0 as usize] ^ registers.r[config.read_reg1 as usize];
        sp_addr0 = (sp_addr0 ^ sp_mix as u32) & scratchpad_l3_mask_64();
        sp_addr1 = (sp_addr1 ^ (sp_mix >> 32) as u32) & scratchpad_l3_mask_64();

        for (index, register) in registers.r.iter_mut().enumerate() {
            let offset = sp_addr0 as usize + 8 * index;
            *register ^= u64::from_le_bytes(scratchpad[offset..offset + 8].try_into().unwrap());
        }

        for index in 0..FLOAT_REGISTER_COUNT {
            registers.f[index] = cvt_packed_int_vec_f128(&scratchpad[sp_addr1 as usize + 8 * index..]);
            registers.e[index] = mask_register_exponent_mantissa(
                config.e_mask,
                cvt_packed_int_vec_f128(
                    &scratchpad[sp_addr1 as usize + 8 * (FLOAT_REGISTER_COUNT + index)..],
                ),
            );
        }

        compiled.execute(&mut registers, scratchpad, &mut config, flags);

        let read_ptr = initialization.dataset_offset + u64::from(mem_ma & cache_line_align_mask());
        let address_register = if flags.contains(RandomXFlag::FLAG_V2) {
            &mut mem_ma
        } else {
            &mut mem_mx
        };
        *address_register ^= (registers.r[config.read_reg2 as usize] ^ registers.r[config.read_reg3 as usize]) as u32;

        xor_dataset_line(source, read_ptr, &mut registers.r)?;
        std::mem::swap(&mut mem_mx, &mut mem_ma);

        for (index, register) in registers.r.iter().copied().enumerate() {
            let offset = sp_addr1 as usize + 8 * index;
            scratchpad[offset..offset + 8].copy_from_slice(&register.to_le_bytes());
        }

        if flags.contains(RandomXFlag::FLAG_V2) {
            let mut freg = registers.f;
            for ekey in registers.e {
                freg[0] = soft_aesenc(freg[0], ekey);
                freg[1] = soft_aesdec(freg[1], ekey);
                freg[2] = soft_aesenc(freg[2], ekey);
                freg[3] = soft_aesdec(freg[3], ekey);
            }
            registers.f = freg;
        } else {
            for index in 0..FLOAT_REGISTER_COUNT {
                registers.f[index] = registers.f[index].xor_bits(registers.e[index]);
            }
        }

        for (index, register) in registers.f.iter().copied().enumerate() {
            let packed = register.packed();
            let offset = sp_addr0 as usize + 16 * index;
            scratchpad[offset..offset + 8].copy_from_slice(&packed.lo.to_le_bytes());
            scratchpad[offset + 8..offset + 16].copy_from_slice(&packed.hi.to_le_bytes());
        }

        sp_addr0 = 0;
        sp_addr1 = 0;
    }

    Ok(registers)
}

fn xor_dataset_line(
    source: DatasetSource<'_>,
    address: u64,
    registers: &mut [u64; 8],
) -> Result<(), RandomXError> {
    match source {
        DatasetSource::Cache(cache) => {
            let dataset_item = cache.dataset_item(address / CACHE_LINE_SIZE as u64);
            for (index, register) in registers.iter_mut().enumerate() {
                let offset = index * std::mem::size_of::<u64>();
                *register ^= u64::from_le_bytes(dataset_item[offset..offset + 8].try_into().unwrap());
            }
            Ok(())
        },
        DatasetSource::Dataset(dataset) => dataset.xor_dataset_line(address, registers),
    }
}

fn blake2b_hash<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    if N == 64 {
        out.copy_from_slice(&Blake2b512::digest(input));
        return out;
    }

    let mut hasher = Blake2bVar::new(N).unwrap();
    hasher.update(input);
    hasher.finalize_variable(&mut out).unwrap();
    out
}

fn pack_a_registers(a: &[Vec128; FLOAT_REGISTER_COUNT]) -> [PackedFpuRegister; FLOAT_REGISTER_COUNT] {
    std::array::from_fn(|index| a[index].packed())
}

fn pack_bytes_as_fpu_registers(bytes: &[u8; 64]) -> [PackedFpuRegister; FLOAT_REGISTER_COUNT] {
    std::array::from_fn(|index| PackedFpuRegister {
        lo: u64::from_le_bytes(bytes[index * 16..index * 16 + 8].try_into().unwrap()),
        hi: u64::from_le_bytes(bytes[index * 16 + 8..index * 16 + 16].try_into().unwrap()),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        allocate_scratchpad, calculate_light_hash_with_scratchpad, float_mask, small_positive_float_bits,
        static_exponent, VmInitialization,
    };
    use crate::{
        oracle::{native_hash, RandomXOracleMode},
        pure::{cache::PureCache, program::Program},
        RandomXFlag,
    };

    #[test]
    fn float_bit_helpers_match_upstream_formula_shape() {
        assert_eq!(small_positive_float_bits(0), 0x3ff0_0000_0000_0000);
        assert_eq!(static_exponent(0), 0x3000_0000_0000_0000);
        assert_eq!(float_mask(0), 0x3000_0000_0000_0000);
        assert_eq!(float_mask(u64::MAX), 0x3f00_0000_003f_ffff);
    }

    #[test]
    fn vm_initialization_maps_program_entropy_like_upstream() {
        let mut program = Program::default();
        for (index, value) in [
            0x0000_0000_0000_0000,
            0x8000_0000_0000_0001,
            0x1000_0000_0000_0002,
            0x2000_0000_0000_0003,
            0x3000_0000_0000_0004,
            0x4000_0000_0000_0005,
            0x5000_0000_0000_0006,
            0x6000_0000_0000_0007,
            0x0000_0000_00ff_ffff,
            0,
            0x1234_5678_9abc_def0,
            0,
            0b1011,
            9,
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
        ]
        .iter()
        .enumerate()
        {
            program.set_entropy(index, *value);
        }

        let init = VmInitialization::from_program(&program);

        assert_eq!(init.a[0].lo, 0x3ff0_0000_0000_0000);
        assert_eq!(init.mem_ma, 0x00ff_ffc0);
        assert_eq!(init.mem_mx, 0x9abc_def0);
        assert_eq!(init.dataset_offset, 576);
        assert_eq!(init.config.read_reg0, 1);
        assert_eq!(init.config.read_reg1, 3);
        assert_eq!(init.config.read_reg2, 4);
        assert_eq!(init.config.read_reg3, 7);
        assert_eq!(init.config.e_mask[0], float_mask(0x0123_4567_89ab_cdef));
        assert_eq!(init.config.e_mask[1], float_mask(0xfedc_ba98_7654_3210));
    }

    #[test]
    fn pure_light_hash_matches_native_oracle_for_legacy_and_v2() {
        let key = b"test key 000";
        let input = b"This is a test";

        for flags in [RandomXFlag::default(), RandomXFlag::FLAG_V2] {
            let cache = PureCache::new(flags, key).unwrap();
            let mut scratchpad = allocate_scratchpad();
            let actual = calculate_light_hash_with_scratchpad(flags, &cache, input, scratchpad.as_mut()).unwrap();
            let expected = native_hash(flags, key, input, RandomXOracleMode::Light).unwrap();
            assert_eq!(actual.as_slice(), expected.as_slice());
        }
    }
}
