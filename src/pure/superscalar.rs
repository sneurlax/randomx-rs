use crate::pure::{blake2_generator::Blake2Generator, config::PROGRAM_COUNT, instruction::Instruction};

pub(crate) const SUPERSCALAR_MAX_SIZE: usize = 3 * super::config::SUPERSCALAR_LATENCY + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SuperscalarInstructionType {
    IsubR = 0,
    IxorR = 1,
    IaddRs = 2,
    ImulR = 3,
    IrorC = 4,
    IaddC7 = 5,
    IxorC7 = 6,
    IaddC8 = 7,
    IxorC8 = 8,
    IaddC9 = 9,
    IxorC9 = 10,
    ImulhR = 11,
    IsmulhR = 12,
    ImulRcp = 13,
}

#[derive(Debug, Clone)]
pub(crate) struct SuperscalarProgram {
    instructions: [Instruction; SUPERSCALAR_MAX_SIZE],
    size: u32,
    address_register: usize,
    ipc: f64,
    code_size: i32,
    macro_ops: i32,
    decode_cycles: i32,
    cpu_latency: i32,
    asic_latency: i32,
    mul_count: i32,
    cpu_latencies: [i32; 8],
    asic_latencies: [i32; 8],
}

impl Default for SuperscalarProgram {
    fn default() -> Self {
        Self {
            instructions: [Instruction::default(); SUPERSCALAR_MAX_SIZE],
            size: 0,
            address_register: 0,
            ipc: 0.0,
            code_size: 0,
            macro_ops: 0,
            decode_cycles: 0,
            cpu_latency: 0,
            asic_latency: 0,
            mul_count: 0,
            cpu_latencies: [0; 8],
            asic_latencies: [0; 8],
        }
    }
}

impl SuperscalarProgram {
    pub(crate) fn instruction(&self, index: usize) -> &Instruction {
        &self.instructions[index]
    }

    pub(crate) fn instruction_mut(&mut self, index: usize) -> &mut Instruction {
        &mut self.instructions[index]
    }

    pub(crate) fn size(&self) -> usize {
        self.size as usize
    }

    pub(crate) fn set_size(&mut self, size: usize) {
        self.size = size as u32;
    }

    pub(crate) fn address_register(&self) -> usize {
        self.address_register
    }

    pub(crate) fn set_address_register(&mut self, address_register: usize) {
        self.address_register = address_register;
    }

    pub(crate) fn cpu_latencies(&self) -> &[i32; 8] {
        &self.cpu_latencies
    }

    pub(crate) fn cpu_latencies_mut(&mut self) -> &mut [i32; 8] {
        &mut self.cpu_latencies
    }

    pub(crate) fn asic_latencies(&self) -> &[i32; 8] {
        &self.asic_latencies
    }

    pub(crate) fn asic_latencies_mut(&mut self) -> &mut [i32; 8] {
        &mut self.asic_latencies
    }

    pub(crate) fn set_metrics(
        &mut self,
        ipc: f64,
        code_size: i32,
        macro_ops: i32,
        decode_cycles: i32,
        cpu_latency: i32,
        asic_latency: i32,
        mul_count: i32,
    ) {
        self.ipc = ipc;
        self.code_size = code_size;
        self.macro_ops = macro_ops;
        self.decode_cycles = decode_cycles;
        self.cpu_latency = cpu_latency;
        self.asic_latency = asic_latency;
        self.mul_count = mul_count;
    }
}

pub(crate) type SuperscalarProgramList = [SuperscalarProgram; PROGRAM_COUNT];

pub(crate) fn empty_program_list() -> SuperscalarProgramList {
    std::array::from_fn(|_| SuperscalarProgram::default())
}

pub(crate) fn generate_superscalar_program(_gen: &mut Blake2Generator) -> SuperscalarProgram {
    todo!("superscalar generation is not implemented")
}

pub(crate) fn execute_superscalar(
    _registers: &mut [u64; 8],
    _program: &SuperscalarProgram,
    _reciprocals: Option<&[u64]>,
) {
    todo!("superscalar execution is not implemented")
}
