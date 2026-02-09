use std::convert::TryInto;
use std::cell::Cell;

use super::config::{DYNAMIC_MANTISSA_MASK, FLOAT_REGISTER_COUNT, REGISTERS_COUNT};

pub(crate) const ROUND_TO_NEAREST: u32 = 0;
pub(crate) const ROUND_DOWN: u32 = 1;
pub(crate) const ROUND_UP: u32 = 2;
pub(crate) const ROUND_TO_ZERO: u32 = 3;

const MXCSR_DEFAULT: u32 = 0x9FC0;
pub(crate) const REGISTER_FILE_SIZE: usize =
    REGISTERS_COUNT * std::mem::size_of::<u64>() + FLOAT_REGISTER_COUNT * std::mem::size_of::<PackedFpuRegister>() * 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct PackedFpuRegister {
    pub(crate) lo: u64,
    pub(crate) hi: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct Vec128 {
    lanes: [u64; 2],
}

impl Vec128 {
    pub(crate) const fn from_u64_lanes(lo: u64, hi: u64) -> Self {
        Self { lanes: [lo, hi] }
    }

    pub(crate) fn from_u32_words(w3: u32, w2: u32, w1: u32, w0: u32) -> Self {
        let lo = (u64::from(w1) << 32) | u64::from(w0);
        let hi = (u64::from(w3) << 32) | u64::from(w2);
        Self::from_u64_lanes(lo, hi)
    }

    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let hi = u64::from_le_bytes(bytes[8..].try_into().unwrap());
        Self::from_u64_lanes(lo, hi)
    }

    pub(crate) fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.lanes[0].to_le_bytes());
        out[8..].copy_from_slice(&self.lanes[1].to_le_bytes());
        out
    }

    pub(crate) fn u64_lanes(self) -> [u64; 2] {
        self.lanes
    }

    pub(crate) fn word_x(self) -> u32 {
        self.lanes[0] as u32
    }

    pub(crate) fn word_y(self) -> u32 {
        (self.lanes[0] >> 32) as u32
    }

    pub(crate) fn word_z(self) -> u32 {
        self.lanes[1] as u32
    }

    pub(crate) fn word_w(self) -> u32 {
        (self.lanes[1] >> 32) as u32
    }

    pub(crate) fn from_f64_lanes(lo: f64, hi: f64) -> Self {
        Self::from_u64_lanes(lo.to_bits(), hi.to_bits())
    }

    pub(crate) fn f64_lanes(self) -> [f64; 2] {
        [f64::from_bits(self.lanes[0]), f64::from_bits(self.lanes[1])]
    }

    pub(crate) fn add_f64(self, other: Self) -> Self {
        let [lo, hi] = self.f64_lanes();
        let [rhs_lo, rhs_hi] = other.f64_lanes();
        Self::from_f64_lanes(lo + rhs_lo, hi + rhs_hi)
    }

    pub(crate) fn sub_f64(self, other: Self) -> Self {
        let [lo, hi] = self.f64_lanes();
        let [rhs_lo, rhs_hi] = other.f64_lanes();
        Self::from_f64_lanes(lo - rhs_lo, hi - rhs_hi)
    }

    pub(crate) fn mul_f64(self, other: Self) -> Self {
        let [lo, hi] = self.f64_lanes();
        let [rhs_lo, rhs_hi] = other.f64_lanes();
        Self::from_f64_lanes(lo * rhs_lo, hi * rhs_hi)
    }

    pub(crate) fn div_f64(self, other: Self) -> Self {
        let [lo, hi] = self.f64_lanes();
        let [rhs_lo, rhs_hi] = other.f64_lanes();
        Self::from_f64_lanes(lo / rhs_lo, hi / rhs_hi)
    }

    pub(crate) fn sqrt_f64(self) -> Self {
        let [lo, hi] = self.f64_lanes();
        Self::from_f64_lanes(lo.sqrt(), hi.sqrt())
    }

    pub(crate) fn swap_f64(self) -> Self {
        Self::from_u64_lanes(self.lanes[1], self.lanes[0])
    }

    pub(crate) fn xor_bits(self, other: Self) -> Self {
        Self::from_u64_lanes(self.lanes[0] ^ other.lanes[0], self.lanes[1] ^ other.lanes[1])
    }

    pub(crate) fn and_bits(self, other: Self) -> Self {
        Self::from_u64_lanes(self.lanes[0] & other.lanes[0], self.lanes[1] & other.lanes[1])
    }

    pub(crate) fn or_bits(self, other: Self) -> Self {
        Self::from_u64_lanes(self.lanes[0] | other.lanes[0], self.lanes[1] | other.lanes[1])
    }

    pub(crate) fn packed(self) -> PackedFpuRegister {
        PackedFpuRegister {
            lo: self.lanes[0],
            hi: self.lanes[1],
        }
    }
}

impl PackedFpuRegister {
    pub(crate) fn vec(self) -> Vec128 {
        Vec128::from_u64_lanes(self.lo, self.hi)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct NativeRegisterFile {
    pub(crate) r: [u64; REGISTERS_COUNT],
    pub(crate) f: [Vec128; FLOAT_REGISTER_COUNT],
    pub(crate) e: [Vec128; FLOAT_REGISTER_COUNT],
    pub(crate) a: [Vec128; FLOAT_REGISTER_COUNT],
}

impl Default for NativeRegisterFile {
    fn default() -> Self {
        Self {
            r: [0; REGISTERS_COUNT],
            f: [Vec128::default(); FLOAT_REGISTER_COUNT],
            e: [Vec128::default(); FLOAT_REGISTER_COUNT],
            a: [Vec128::default(); FLOAT_REGISTER_COUNT],
        }
    }
}

impl NativeRegisterFile {
    pub(crate) fn serialized_with_a(&self, a: [PackedFpuRegister; FLOAT_REGISTER_COUNT]) -> [u8; REGISTER_FILE_SIZE] {
        let mut out = [0u8; REGISTER_FILE_SIZE];
        let mut offset = 0usize;

        for register in self.r {
            out[offset..offset + 8].copy_from_slice(&register.to_le_bytes());
            offset += 8;
        }

        for registers in [&self.f, &self.e] {
            for register in registers.iter().copied() {
                let packed = register.packed();
                out[offset..offset + 8].copy_from_slice(&packed.lo.to_le_bytes());
                out[offset + 8..offset + 16].copy_from_slice(&packed.hi.to_le_bytes());
                offset += 16;
            }
        }

        for packed in a {
            out[offset..offset + 8].copy_from_slice(&packed.lo.to_le_bytes());
            out[offset + 8..offset + 16].copy_from_slice(&packed.hi.to_le_bytes());
            offset += 16;
        }

        out
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FloatState {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    X86(u32),
    Fallback(u32),
}

thread_local! {
    static FALLBACK_ROUNDING_MODE: Cell<u32> = const { Cell::new(ROUND_TO_NEAREST) };
}

pub(crate) fn capture_float_state() -> FloatState {
    #[cfg(target_arch = "x86")]
    {
        return FloatState::X86(unsafe { core::arch::x86::_mm_getcsr() });
    }
    #[cfg(target_arch = "x86_64")]
    {
        return FloatState::X86(unsafe { core::arch::x86_64::_mm_getcsr() });
    }

    #[allow(unreachable_code)]
    FloatState::Fallback(get_rounding_mode())
}

pub(crate) fn restore_float_state(state: FloatState) {
    match state {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        FloatState::X86(value) => {
            #[cfg(target_arch = "x86")]
            unsafe {
                core::arch::x86::_mm_setcsr(value);
            }
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::x86_64::_mm_setcsr(value);
            }
        },
        FloatState::Fallback(mode) => set_rounding_mode(mode),
    }
}

pub(crate) fn reset_float_state() {
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::x86::_mm_setcsr(MXCSR_DEFAULT);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_setcsr(MXCSR_DEFAULT);
        return;
    }

    FALLBACK_ROUNDING_MODE.with(|mode| mode.set(ROUND_TO_NEAREST));
}

pub(crate) fn set_rounding_mode(mode: u32) {
    let mode = mode & 3;
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::x86::_mm_setcsr(MXCSR_DEFAULT | (mode << 13));
        return;
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_setcsr(MXCSR_DEFAULT | (mode << 13));
        return;
    }

    FALLBACK_ROUNDING_MODE.with(|current| current.set(mode));
}

pub(crate) fn get_rounding_mode() -> u32 {
    #[cfg(target_arch = "x86")]
    {
        return unsafe { (core::arch::x86::_mm_getcsr() >> 13) & 3 };
    }
    #[cfg(target_arch = "x86_64")]
    {
        return unsafe { (core::arch::x86_64::_mm_getcsr() >> 13) & 3 };
    }

    FALLBACK_ROUNDING_MODE.with(Cell::get)
}

pub(crate) fn set_vec_f128(x1: u64, x0: u64) -> Vec128 {
    Vec128::from_u64_lanes(x0, x1)
}

pub(crate) fn set1_vec_f128(x: u64) -> Vec128 {
    Vec128::from_u64_lanes(x, x)
}

pub(crate) fn cast_vec_i2f(x: Vec128) -> Vec128 {
    x
}

pub(crate) fn cast_vec_f2i(x: Vec128) -> Vec128 {
    x
}

pub(crate) fn cvt_packed_int_vec_f128(bytes: &[u8]) -> Vec128 {
    let lo = i32::from_le_bytes(bytes[..4].try_into().unwrap()) as f64;
    let hi = i32::from_le_bytes(bytes[4..8].try_into().unwrap()) as f64;
    Vec128::from_f64_lanes(lo, hi)
}

pub(crate) fn load_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

pub(crate) fn store_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn mulh(a: u64, b: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) >> 64) as u64
}

pub(crate) fn smulh(a: i64, b: i64) -> i64 {
    (((a as i128) * (b as i128)) >> 64) as i64
}

pub(crate) fn rotl(a: u64, b: u32) -> u64 {
    a.rotate_left(b & 63)
}

pub(crate) fn rotr(a: u64, b: u32) -> u64 {
    a.rotate_right(b & 63)
}

pub(crate) fn sign_extend_imm32(imm: u32) -> u64 {
    imm as i32 as i64 as u64
}

pub(crate) fn mask_register_exponent_mantissa(mask: [u64; 2], value: Vec128) -> Vec128 {
    let mantissa_mask = set1_vec_f128(DYNAMIC_MANTISSA_MASK);
    let exponent_mask = set_vec_f128(mask[1], mask[0]);
    value.and_bits(mantissa_mask).or_bits(exponent_mask)
}

#[cfg(test)]
mod tests {
    use super::{
        capture_float_state, cvt_packed_int_vec_f128, restore_float_state, rotl, rotr, set_rounding_mode, smulh,
        Vec128, ROUND_DOWN, ROUND_TO_NEAREST,
    };

    #[test]
    fn vector_word_layout_matches_sse_contract() {
        let vec = Vec128::from_u32_words(4, 3, 2, 1);
        assert_eq!(vec.word_x(), 1);
        assert_eq!(vec.word_y(), 2);
        assert_eq!(vec.word_z(), 3);
        assert_eq!(vec.word_w(), 4);
    }

    #[test]
    fn packed_int_conversion_matches_randomx_layout() {
        let vec = cvt_packed_int_vec_f128(&[
            0xff, 0xff, 0xff, 0xff, // -1
            0x2a, 0x00, 0x00, 0x00, // 42
        ]);
        assert_eq!(vec.f64_lanes(), [-1.0, 42.0]);
    }

    #[test]
    fn integer_helpers_match_upstream_semantics() {
        assert_eq!(rotl(1, 63), 1u64 << 63);
        assert_eq!(rotr(1, 1), 1u64 << 63);
        assert_eq!(smulh(-5, 7), -1);
    }

    #[test]
    fn rounding_mode_helpers_restore_state() {
        let saved = capture_float_state();
        set_rounding_mode(ROUND_DOWN);
        assert_eq!(super::get_rounding_mode(), ROUND_DOWN);
        restore_float_state(saved);
        set_rounding_mode(ROUND_TO_NEAREST);
    }
}
