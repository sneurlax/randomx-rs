use crate::RandomXFlag;

use super::{
    config::{
        condition_mask, scratchpad_l1_mask, scratchpad_l2_mask, scratchpad_l3_mask, FLOAT_REGISTER_COUNT,
        JUMP_OFFSET, REGISTERS_COUNT, REGISTER_NEEDS_DISPLACEMENT, STORE_L3_CONDITION,
    },
    instruction::{Instruction, InstructionType},
    program::{Program, ProgramConfiguration},
    registers::{
        cvt_packed_int_vec_f128, load_u64, mask_register_exponent_mantissa, mulh, rotr, rotl, set_rounding_mode,
        sign_extend_imm32, smulh, store_u64, NativeRegisterFile, Vec128,
    },
};

const ZERO_SOURCE: usize = usize::MAX;
const IMM_SOURCE: usize = usize::MAX - 1;

const CEIL_IADD_RS: u16 = 16;
const CEIL_IADD_M: u16 = 23;
const CEIL_ISUB_R: u16 = 39;
const CEIL_ISUB_M: u16 = 46;
const CEIL_IMUL_R: u16 = 62;
const CEIL_IMUL_M: u16 = 66;
const CEIL_IMULH_R: u16 = 70;
const CEIL_IMULH_M: u16 = 71;
const CEIL_ISMULH_R: u16 = 75;
const CEIL_ISMULH_M: u16 = 76;
const CEIL_IMUL_RCP: u16 = 84;
const CEIL_INEG_R: u16 = 86;
const CEIL_IXOR_R: u16 = 101;
const CEIL_IXOR_M: u16 = 106;
const CEIL_IROR_R: u16 = 114;
const CEIL_IROL_R: u16 = 116;
const CEIL_ISWAP_R: u16 = 120;
const CEIL_FSWAP_R: u16 = 124;
const CEIL_FADD_R: u16 = 140;
const CEIL_FADD_M: u16 = 145;
const CEIL_FSUB_R: u16 = 161;
const CEIL_FSUB_M: u16 = 166;
const CEIL_FSCAL_R: u16 = 172;
const CEIL_FMUL_R: u16 = 204;
const CEIL_FDIV_M: u16 = 208;
const CEIL_FSQRT_R: u16 = 214;
const CEIL_CBRANCH: u16 = 239;
const CEIL_CFROUND: u16 = 240;
const CEIL_ISTORE: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloatBank {
    F,
    E,
    A,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompiledInstruction {
    pub(crate) kind: InstructionType,
    int_dst: usize,
    int_src: usize,
    float_dst: usize,
    float_src: usize,
    float_dst_bank: FloatBank,
    float_src_bank: FloatBank,
    imm: u64,
    target: i16,
    shift: u16,
    mem_mask: u32,
}

impl Default for CompiledInstruction {
    fn default() -> Self {
        Self {
            kind: InstructionType::Nop,
            int_dst: 0,
            int_src: ZERO_SOURCE,
            float_dst: 0,
            float_src: 0,
            float_dst_bank: FloatBank::F,
            float_src_bank: FloatBank::F,
            imm: 0,
            target: 0,
            shift: 0,
            mem_mask: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledProgram {
    instructions: Vec<CompiledInstruction>,
}

impl CompiledProgram {
    pub(crate) fn compile(program: &Program, flags: RandomXFlag) -> Self {
        let mut register_usage = [-1i32; REGISTERS_COUNT];
        let mut instructions = Vec::with_capacity(Program::size(flags));

        for index in 0..Program::size(flags) {
            let instruction = compile_instruction(program.instruction(index), index as i32, &mut register_usage);
            instructions.push(instruction);
        }

        Self { instructions }
    }

    pub(crate) fn execute(
        &self,
        registers: &mut NativeRegisterFile,
        scratchpad: &mut [u8],
        config: &mut ProgramConfiguration,
        flags: RandomXFlag,
    ) {
        let mut pc = 0i32;
        let limit = self.instructions.len() as i32;
        while pc < limit {
            let instruction = self.instructions[pc as usize];
            execute_instruction(instruction, registers, &mut pc, scratchpad, config, flags);
            pc += 1;
        }
    }
}

fn compile_instruction(instr: &Instruction, index: i32, register_usage: &mut [i32; REGISTERS_COUNT]) -> CompiledInstruction {
    let opcode = u16::from(instr.opcode);
    let mut compiled = CompiledInstruction::default();

    if opcode < CEIL_IADD_RS {
        let dst = instr.dst as usize % REGISTERS_COUNT;
        let src = instr.src as usize % REGISTERS_COUNT;
        compiled.kind = InstructionType::IaddRs;
        compiled.int_dst = dst;
        compiled.int_src = src;
        compiled.shift = instr.mod_shift() as u16;
        compiled.imm = if dst == REGISTER_NEEDS_DISPLACEMENT {
            sign_extend_imm32(instr.imm32())
        } else {
            0
        };
        register_usage[dst] = index;
        return compiled;
    }

    if opcode < CEIL_IADD_M {
        return compile_int_memory(instr, InstructionType::IaddM, index, register_usage);
    }
    if opcode < CEIL_ISUB_R {
        return compile_int_register(instr, InstructionType::IsubR, index, register_usage);
    }
    if opcode < CEIL_ISUB_M {
        return compile_int_memory(instr, InstructionType::IsubM, index, register_usage);
    }
    if opcode < CEIL_IMUL_R {
        return compile_int_register(instr, InstructionType::ImulR, index, register_usage);
    }
    if opcode < CEIL_IMUL_M {
        return compile_int_memory(instr, InstructionType::ImulM, index, register_usage);
    }
    if opcode < CEIL_IMULH_R {
        return compile_high_mul_register(instr, InstructionType::ImulhR, index, register_usage);
    }
    if opcode < CEIL_IMULH_M {
        return compile_int_memory(instr, InstructionType::ImulhM, index, register_usage);
    }
    if opcode < CEIL_ISMULH_R {
        return compile_high_mul_register(instr, InstructionType::IsmulhR, index, register_usage);
    }
    if opcode < CEIL_ISMULH_M {
        return compile_int_memory(instr, InstructionType::IsmulhM, index, register_usage);
    }
    if opcode < CEIL_IMUL_RCP {
        let divisor = instr.imm32();
        if divisor != 0 && divisor & (divisor - 1) != 0 {
            let dst = instr.dst as usize % REGISTERS_COUNT;
            compiled.kind = InstructionType::ImulR;
            compiled.int_dst = dst;
            compiled.int_src = IMM_SOURCE;
            compiled.imm = crate::pure::reciprocal::reciprocal(divisor);
            register_usage[dst] = index;
        }
        return compiled;
    }
    if opcode < CEIL_INEG_R {
        let dst = instr.dst as usize % REGISTERS_COUNT;
        compiled.kind = InstructionType::InegR;
        compiled.int_dst = dst;
        register_usage[dst] = index;
        return compiled;
    }
    if opcode < CEIL_IXOR_R {
        return compile_int_register(instr, InstructionType::IxorR, index, register_usage);
    }
    if opcode < CEIL_IXOR_M {
        return compile_int_memory(instr, InstructionType::IxorM, index, register_usage);
    }
    if opcode < CEIL_IROR_R {
        return compile_rotation(instr, InstructionType::IrorR, index, register_usage);
    }
    if opcode < CEIL_IROL_R {
        return compile_rotation(instr, InstructionType::IrolR, index, register_usage);
    }
    if opcode < CEIL_ISWAP_R {
        let dst = instr.dst as usize % REGISTERS_COUNT;
        let src = instr.src as usize % REGISTERS_COUNT;
        if dst != src {
            compiled.kind = InstructionType::IswapR;
            compiled.int_dst = dst;
            compiled.int_src = src;
            register_usage[dst] = index;
            register_usage[src] = index;
        }
        return compiled;
    }
    if opcode < CEIL_FSWAP_R {
        compiled.kind = InstructionType::FswapR;
        compiled.float_dst = instr.dst as usize % REGISTERS_COUNT % FLOAT_REGISTER_COUNT;
        compiled.float_dst_bank = if (instr.dst as usize % REGISTERS_COUNT) < FLOAT_REGISTER_COUNT {
            FloatBank::F
        } else {
            FloatBank::E
        };
        return compiled;
    }
    if opcode < CEIL_FADD_R {
        return compile_float_register(instr, InstructionType::FaddR, FloatBank::F, FloatBank::A);
    }
    if opcode < CEIL_FADD_M {
        return compile_float_memory(instr, InstructionType::FaddM, FloatBank::F);
    }
    if opcode < CEIL_FSUB_R {
        return compile_float_register(instr, InstructionType::FsubR, FloatBank::F, FloatBank::A);
    }
    if opcode < CEIL_FSUB_M {
        return compile_float_memory(instr, InstructionType::FsubM, FloatBank::F);
    }
    if opcode < CEIL_FSCAL_R {
        compiled.kind = InstructionType::FscalR;
        compiled.float_dst = instr.dst as usize % FLOAT_REGISTER_COUNT;
        compiled.float_dst_bank = FloatBank::F;
        return compiled;
    }
    if opcode < CEIL_FMUL_R {
        return compile_float_register(instr, InstructionType::FmulR, FloatBank::E, FloatBank::A);
    }
    if opcode < CEIL_FDIV_M {
        return compile_float_memory(instr, InstructionType::FdivM, FloatBank::E);
    }
    if opcode < CEIL_FSQRT_R {
        compiled.kind = InstructionType::FsqrtR;
        compiled.float_dst = instr.dst as usize % FLOAT_REGISTER_COUNT;
        compiled.float_dst_bank = FloatBank::E;
        return compiled;
    }
    if opcode < CEIL_CBRANCH {
        let creg = instr.dst as usize % REGISTERS_COUNT;
        let shift = instr.mod_cond() as u32 + JUMP_OFFSET;
        compiled.kind = InstructionType::Cbranch;
        compiled.int_dst = creg;
        compiled.target = register_usage[creg] as i16;
        compiled.imm = sign_extend_imm32(instr.imm32()) | (1u64 << shift);
        if JUMP_OFFSET > 0 || shift > 0 {
            compiled.imm &= !(1u64 << (shift - 1));
        }
        compiled.mem_mask = condition_mask() << shift;
        for usage in register_usage.iter_mut() {
            *usage = index;
        }
        return compiled;
    }
    if opcode < CEIL_CFROUND {
        compiled.kind = InstructionType::Cfround;
        compiled.int_src = instr.src as usize % REGISTERS_COUNT;
        compiled.imm = u64::from(instr.imm32() & 63);
        return compiled;
    }
    if opcode < CEIL_ISTORE {
        compiled.kind = InstructionType::Istore;
        compiled.int_dst = instr.dst as usize % REGISTERS_COUNT;
        compiled.int_src = instr.src as usize % REGISTERS_COUNT;
        compiled.imm = sign_extend_imm32(instr.imm32());
        compiled.mem_mask = if instr.mod_cond() < STORE_L3_CONDITION {
            if instr.mod_mem() != 0 {
                scratchpad_l1_mask()
            } else {
                scratchpad_l2_mask()
            }
        } else {
            scratchpad_l3_mask()
        };
        return compiled;
    }

    compiled
}

fn compile_int_register(
    instr: &Instruction,
    kind: InstructionType,
    index: i32,
    register_usage: &mut [i32; REGISTERS_COUNT],
) -> CompiledInstruction {
    let dst = instr.dst as usize % REGISTERS_COUNT;
    let src = instr.src as usize % REGISTERS_COUNT;
    let mut compiled = CompiledInstruction {
        kind,
        int_dst: dst,
        ..CompiledInstruction::default()
    };
    if src == dst {
        compiled.int_src = IMM_SOURCE;
        compiled.imm = sign_extend_imm32(instr.imm32());
    } else {
        compiled.int_src = src;
    }
    register_usage[dst] = index;
    compiled
}

fn compile_rotation(
    instr: &Instruction,
    kind: InstructionType,
    index: i32,
    register_usage: &mut [i32; REGISTERS_COUNT],
) -> CompiledInstruction {
    let dst = instr.dst as usize % REGISTERS_COUNT;
    let src = instr.src as usize % REGISTERS_COUNT;
    let mut compiled = CompiledInstruction {
        kind,
        int_dst: dst,
        ..CompiledInstruction::default()
    };
    if src == dst {
        compiled.int_src = IMM_SOURCE;
        compiled.imm = u64::from(instr.imm32());
    } else {
        compiled.int_src = src;
    }
    register_usage[dst] = index;
    compiled
}

fn compile_high_mul_register(
    instr: &Instruction,
    kind: InstructionType,
    index: i32,
    register_usage: &mut [i32; REGISTERS_COUNT],
) -> CompiledInstruction {
    let dst = instr.dst as usize % REGISTERS_COUNT;
    let src = instr.src as usize % REGISTERS_COUNT;
    register_usage[dst] = index;
    CompiledInstruction {
        kind,
        int_dst: dst,
        int_src: src,
        ..CompiledInstruction::default()
    }
}

fn compile_int_memory(
    instr: &Instruction,
    kind: InstructionType,
    index: i32,
    register_usage: &mut [i32; REGISTERS_COUNT],
) -> CompiledInstruction {
    let dst = instr.dst as usize % REGISTERS_COUNT;
    let src = instr.src as usize % REGISTERS_COUNT;
    register_usage[dst] = index;
    CompiledInstruction {
        kind,
        int_dst: dst,
        int_src: if src == dst { ZERO_SOURCE } else { src },
        imm: sign_extend_imm32(instr.imm32()),
        mem_mask: if src == dst {
            scratchpad_l3_mask()
        } else if instr.mod_mem() != 0 {
            scratchpad_l1_mask()
        } else {
            scratchpad_l2_mask()
        },
        ..CompiledInstruction::default()
    }
}

fn compile_float_register(
    instr: &Instruction,
    kind: InstructionType,
    dst_bank: FloatBank,
    src_bank: FloatBank,
) -> CompiledInstruction {
    CompiledInstruction {
        kind,
        float_dst: instr.dst as usize % FLOAT_REGISTER_COUNT,
        float_src: instr.src as usize % FLOAT_REGISTER_COUNT,
        float_dst_bank: dst_bank,
        float_src_bank: src_bank,
        ..CompiledInstruction::default()
    }
}

fn compile_float_memory(instr: &Instruction, kind: InstructionType, dst_bank: FloatBank) -> CompiledInstruction {
    CompiledInstruction {
        kind,
        float_dst: instr.dst as usize % FLOAT_REGISTER_COUNT,
        int_src: instr.src as usize % REGISTERS_COUNT,
        float_dst_bank: dst_bank,
        imm: sign_extend_imm32(instr.imm32()),
        mem_mask: if instr.mod_mem() != 0 {
            scratchpad_l1_mask()
        } else {
            scratchpad_l2_mask()
        },
        ..CompiledInstruction::default()
    }
}

fn int_source(compiled: CompiledInstruction, registers: &NativeRegisterFile) -> u64 {
    match compiled.int_src {
        ZERO_SOURCE => 0,
        IMM_SOURCE => compiled.imm,
        index => registers.r[index],
    }
}

fn float_register(registers: &NativeRegisterFile, bank: FloatBank, index: usize) -> Vec128 {
    match bank {
        FloatBank::F => registers.f[index],
        FloatBank::E => registers.e[index],
        FloatBank::A => registers.a[index],
    }
}

fn float_register_mut(registers: &mut NativeRegisterFile, bank: FloatBank, index: usize) -> &mut Vec128 {
    match bank {
        FloatBank::F => &mut registers.f[index],
        FloatBank::E => &mut registers.e[index],
        FloatBank::A => &mut registers.a[index],
    }
}

fn scratchpad_address(compiled: CompiledInstruction, registers: &NativeRegisterFile) -> usize {
    (int_source(compiled, registers).wrapping_add(compiled.imm) & u64::from(compiled.mem_mask)) as usize
}

fn execute_instruction(
    compiled: CompiledInstruction,
    registers: &mut NativeRegisterFile,
    pc: &mut i32,
    scratchpad: &mut [u8],
    config: &mut ProgramConfiguration,
    flags: RandomXFlag,
) {
    match compiled.kind {
        InstructionType::IaddRs => {
            let src = registers.r[compiled.int_src];
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst]
                .wrapping_add(src.wrapping_shl(u32::from(compiled.shift)))
                .wrapping_add(compiled.imm);
        },
        InstructionType::IaddM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_add(value);
        },
        InstructionType::IsubR => {
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_sub(int_source(compiled, registers));
        },
        InstructionType::IsubM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_sub(value);
        },
        InstructionType::ImulR => {
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_mul(int_source(compiled, registers));
        },
        InstructionType::ImulM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_mul(value);
        },
        InstructionType::ImulhR => {
            registers.r[compiled.int_dst] = mulh(registers.r[compiled.int_dst], registers.r[compiled.int_src]);
        },
        InstructionType::ImulhM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] = mulh(registers.r[compiled.int_dst], value);
        },
        InstructionType::IsmulhR => {
            registers.r[compiled.int_dst] =
                smulh(registers.r[compiled.int_dst] as i64, registers.r[compiled.int_src] as i64) as u64;
        },
        InstructionType::IsmulhM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] = smulh(registers.r[compiled.int_dst] as i64, value as i64) as u64;
        },
        InstructionType::InegR => {
            registers.r[compiled.int_dst] = (!registers.r[compiled.int_dst]).wrapping_add(1);
        },
        InstructionType::IxorR => {
            registers.r[compiled.int_dst] ^= int_source(compiled, registers);
        },
        InstructionType::IxorM => {
            let value = load_u64(scratchpad, scratchpad_address(compiled, registers));
            registers.r[compiled.int_dst] ^= value;
        },
        InstructionType::IrorR => {
            registers.r[compiled.int_dst] =
                rotr(registers.r[compiled.int_dst], (int_source(compiled, registers) & 63) as u32);
        },
        InstructionType::IrolR => {
            registers.r[compiled.int_dst] =
                rotl(registers.r[compiled.int_dst], (int_source(compiled, registers) & 63) as u32);
        },
        InstructionType::IswapR => {
            registers.r.swap(compiled.int_dst, compiled.int_src);
        },
        InstructionType::FswapR => {
            let current = *float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst) = current.swap_f64();
        },
        InstructionType::FaddR => {
            let source = float_register(registers, compiled.float_src_bank, compiled.float_src);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.add_f64(source);
        },
        InstructionType::FaddM => {
            let source = cvt_packed_int_vec_f128(&scratchpad[scratchpad_address(compiled, registers)..]);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.add_f64(source);
        },
        InstructionType::FsubR => {
            let source = float_register(registers, compiled.float_src_bank, compiled.float_src);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.sub_f64(source);
        },
        InstructionType::FsubM => {
            let source = cvt_packed_int_vec_f128(&scratchpad[scratchpad_address(compiled, registers)..]);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.sub_f64(source);
        },
        InstructionType::FscalR => {
            let mask = Vec128::from_u64_lanes(0x80F0_0000_0000_0000, 0x80F0_0000_0000_0000);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.xor_bits(mask);
        },
        InstructionType::FmulR => {
            let source = float_register(registers, compiled.float_src_bank, compiled.float_src);
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.mul_f64(source);
        },
        InstructionType::FdivM => {
            let source = mask_register_exponent_mantissa(
                config.e_mask,
                cvt_packed_int_vec_f128(&scratchpad[scratchpad_address(compiled, registers)..]),
            );
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.div_f64(source);
        },
        InstructionType::FsqrtR => {
            let dst = float_register_mut(registers, compiled.float_dst_bank, compiled.float_dst);
            *dst = dst.sqrt_f64();
        },
        InstructionType::Cbranch => {
            registers.r[compiled.int_dst] = registers.r[compiled.int_dst].wrapping_add(compiled.imm);
            if registers.r[compiled.int_dst] & u64::from(compiled.mem_mask) == 0 {
                *pc = i32::from(compiled.target);
            }
        },
        InstructionType::Cfround => {
            let source = rotr(registers.r[compiled.int_src], compiled.imm as u32);
            if !flags.contains(RandomXFlag::FLAG_V2) || (source & 60) == 0 {
                set_rounding_mode((source % 4) as u32);
            }
        },
        InstructionType::Istore => {
            let address = ((registers.r[compiled.int_dst].wrapping_add(compiled.imm)) & u64::from(compiled.mem_mask))
                as usize;
            store_u64(scratchpad, address, registers.r[compiled.int_src]);
        },
        InstructionType::Nop | InstructionType::ImulRcp => {},
    }
}

#[cfg(test)]
mod tests {
    use super::{compile_instruction, execute_instruction, CompiledProgram, REGISTERS_COUNT};
    use crate::{
        pure::{
            instruction::Instruction,
            program::{Program, ProgramConfiguration},
            registers::{set_rounding_mode, NativeRegisterFile, Vec128, ROUND_DOWN, ROUND_TO_NEAREST, ROUND_UP},
        },
        RandomXFlag,
    };

    fn vec_hex(vec: Vec128) -> String {
        hex::encode(vec.to_bytes())
    }

    #[test]
    fn cbranch_and_cfround_compile_from_opcode_boundaries() {
        let mut program = Program::default();
        program.instruction_mut(0).opcode = (super::CEIL_CBRANCH - 1) as u8;
        program.instruction_mut(1).opcode = (super::CEIL_CFROUND - 1) as u8;

        let compiled = CompiledProgram::compile(&program, RandomXFlag::default());
        assert_eq!(compiled.instructions[0].kind, super::InstructionType::Cbranch);
        assert_eq!(compiled.instructions[1].kind, super::InstructionType::Cfround);
    }

    #[test]
    fn imul_rcp_nops_for_power_of_two_divisors() {
        let mut instruction = Instruction::default();
        instruction.opcode = (super::CEIL_IMUL_RCP - 1) as u8;
        instruction.set_imm32(8);
        let mut program = Program::default();
        *program.instruction_mut(0) = instruction;

        let compiled = CompiledProgram::compile(&program, RandomXFlag::default());
        assert_eq!(compiled.instructions[0].kind, super::InstructionType::Nop);
    }

    #[test]
    fn fadd_r_tracks_rounding_mode() {
        let mut usage = [-1; REGISTERS_COUNT];
        let mut instruction = Instruction::default();
        instruction.opcode = (super::CEIL_FADD_R - 1) as u8;
        instruction.dst = 0;
        instruction.src = 1;
        let compiled = compile_instruction(&instruction, 0, &mut usage);
        let mut registers = NativeRegisterFile::default();
        let mut pc = 0i32;
        let mut config = ProgramConfiguration::default();
        registers.f[0] = Vec128::from_u64_lanes(0xc1ce30b3c4223576, 0x3ffd2c97cc4ef015);
        registers.a[1] = Vec128::from_u64_lanes(0x40b8f684057a59e1, 0x402a26a86a60c8fb);

        set_rounding_mode(ROUND_TO_NEAREST);
        execute_instruction(compiled, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.f[0]), "b932e048a730cec1fea6ea633bcc2d40");

        registers.f[0] = Vec128::from_u64_lanes(0xc1ce30b3c4223576, 0x3ffd2c97cc4ef015);
        registers.a[1] = Vec128::from_u64_lanes(0x40b8f684057a59e1, 0x402a26a86a60c8fb);
        set_rounding_mode(ROUND_DOWN);
        execute_instruction(compiled, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.f[0]), "b932e048a730cec1fda6ea633bcc2d40");

        registers.f[0] = Vec128::from_u64_lanes(0xc1ce30b3c4223576, 0x3ffd2c97cc4ef015);
        registers.a[1] = Vec128::from_u64_lanes(0x40b8f684057a59e1, 0x402a26a86a60c8fb);
        set_rounding_mode(ROUND_UP);
        execute_instruction(compiled, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.f[0]), "b832e048a730cec1fea6ea633bcc2d40");
    }

    #[test]
    fn fdiv_m_masks_exponent_and_uses_rounding_mode() {
        let mut usage = [-1; REGISTERS_COUNT];
        let mut instruction = Instruction::default();
        instruction.opcode = (super::CEIL_FDIV_M - 1) as u8;
        instruction.dst = 0;
        instruction.src = 1;
        instruction.mod_ = 3;
        instruction.set_imm32(3_234_567_890);
        let compiled = compile_instruction(&instruction, 0, &mut usage);
        let mut registers = NativeRegisterFile::default();
        let mut scratchpad = [0u8; 8];
        scratchpad[..4].copy_from_slice(&0xd350_a1b6u32.to_le_bytes());
        scratchpad[4..8].copy_from_slice(&0x8b24_60d9u32.to_le_bytes());
        let mut pc = 0i32;
        let mut config = ProgramConfiguration {
            e_mask: [0x3a00_0000_0005_d11a, 0x3900_0000_001b_a31e],
            ..ProgramConfiguration::default()
        };
        registers.e[0] = Vec128::from_u64_lanes(0x411b414296ce93b6, 0x41937f76fede16ee);
        registers.r[1] = 0xffff_ffff_ffff_e930;

        set_rounding_mode(ROUND_TO_NEAREST);
        execute_instruction(compiled, &mut registers, &mut pc, &mut scratchpad, &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.e[0]), "e7b269639484434632474a66635ba547");

        registers.e[0] = Vec128::from_u64_lanes(0x411b414296ce93b6, 0x41937f76fede16ee);
        set_rounding_mode(ROUND_DOWN);
        execute_instruction(compiled, &mut registers, &mut pc, &mut scratchpad, &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.e[0]), "e6b269639484434632474a66635ba547");
    }

    #[test]
    fn fsqrt_r_uses_current_rounding_mode() {
        let mut usage = [-1; REGISTERS_COUNT];
        let mut instruction = Instruction::default();
        instruction.opcode = (super::CEIL_FSQRT_R - 1) as u8;
        instruction.dst = 0;
        let compiled = compile_instruction(&instruction, 0, &mut usage);
        let mut registers = NativeRegisterFile::default();
        let mut pc = 0i32;
        let mut config = ProgramConfiguration::default();
        registers.e[0] = Vec128::from_u64_lanes(0x40526a7e778d9824, 0x41b6b21c11affea7);

        set_rounding_mode(ROUND_TO_NEAREST);
        execute_instruction(compiled, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(vec_hex(registers.e[0]), "e81f300b612a21408dbaa33f570ed340");
    }

    #[test]
    fn integer_execute_paths_match_upstream_vectors() {
        let mut usage = [-1; REGISTERS_COUNT];

        let mut imulh = Instruction::default();
        imulh.opcode = (super::CEIL_IMULH_R - 1) as u8;
        imulh.dst = 0;
        imulh.src = 1;
        let compiled_imulh = compile_instruction(&imulh, 0, &mut usage);
        let mut registers = NativeRegisterFile::default();
        let mut pc = 0i32;
        let mut config = ProgramConfiguration::default();
        registers.r[0] = 0xBC55_0E96_BA88_A72B;
        registers.r[1] = 0xF539_1FA9_F18D_6273;
        execute_instruction(compiled_imulh, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(registers.r[0], 0xB467_6D31_D2B3_4883);

        let mut ismulh = Instruction::default();
        ismulh.opcode = (super::CEIL_ISMULH_R - 1) as u8;
        ismulh.dst = 0;
        ismulh.src = 1;
        let compiled_ismulh = compile_instruction(&ismulh, 0, &mut usage);
        registers.r[0] = 0xBC55_0E96_BA88_A72B;
        registers.r[1] = 0xF539_1FA9_F18D_6273;
        execute_instruction(compiled_ismulh, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(registers.r[0], 0x02D9_3EF1_269D_3EE5);

        let mut iror = Instruction::default();
        iror.opcode = (super::CEIL_IROR_R - 1) as u8;
        iror.dst = 0;
        iror.src = 1;
        let compiled_iror = compile_instruction(&iror, 0, &mut usage);
        registers.r[0] = 953_360_005_391_419_562;
        registers.r[1] = 4_569_451_684_712_230_561;
        execute_instruction(compiled_iror, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(registers.r[0], 0xD835_C455_069D_81EF);

        let mut irol = Instruction::default();
        irol.opcode = (super::CEIL_IROL_R - 1) as u8;
        irol.dst = 0;
        irol.src = 1;
        let compiled_irol = compile_instruction(&irol, 0, &mut usage);
        registers.r[0] = 953_360_005_391_419_562;
        registers.r[1] = 4_569_451_684_712_230_561;
        execute_instruction(compiled_irol, &mut registers, &mut pc, &mut [], &mut config, RandomXFlag::default());
        assert_eq!(registers.r[0], 6_978_065_200_552_740_799);
    }

    #[test]
    fn cfround_and_cbranch_match_upstream_expectations() {
        let mut usage = [-1; REGISTERS_COUNT];
        let mut cbranch = Instruction::default();
        cbranch.opcode = (super::CEIL_CBRANCH - 1) as u8;
        cbranch.dst = 0;
        cbranch.mod_ = 48;
        cbranch.set_imm32(3_234_567_890);
        let compiled_cbranch_first = compile_instruction(&cbranch, 100, &mut usage);
        let compiled_cbranch_second = compile_instruction(&cbranch, 200, &mut usage);
        assert_eq!(compiled_cbranch_first.imm, 0xFFFF_FFFFC0CB_9AD2);
        assert_eq!(compiled_cbranch_first.mem_mask, 0x7f800);
        assert_eq!(compiled_cbranch_second.target, 100);

        let mut registers = NativeRegisterFile::default();
        let mut pc = 200i32;
        let mut config = ProgramConfiguration::default();
        registers.r[0] = 0;
        execute_instruction(
            compiled_cbranch_second,
            &mut registers,
            &mut pc,
            &mut [],
            &mut config,
            RandomXFlag::default(),
        );
        assert_eq!(pc, 200);

        registers.r[0] = 0xFFFF_FFFF_FFFC_6800;
        execute_instruction(
            compiled_cbranch_second,
            &mut registers,
            &mut pc,
            &mut [],
            &mut config,
            RandomXFlag::default(),
        );
        assert_eq!(pc, 100);

        let mut cfround = Instruction::default();
        cfround.opcode = (super::CEIL_CFROUND - 1) as u8;
        cfround.src = 1;
        cfround.set_imm32(3_234_567_890);
        let compiled_cfround = compile_instruction(&cfround, 0, &mut usage);
        assert_eq!(compiled_cfround.imm, 18);
    }
}
