use crate::{pure::config::PROGRAM_MAX_SIZE, RandomXFlag};

use super::{config::program_size, instruction::Instruction};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct ProgramConfiguration {
    pub(crate) e_mask: [u64; 2],
    pub(crate) read_reg0: u32,
    pub(crate) read_reg1: u32,
    pub(crate) read_reg2: u32,
    pub(crate) read_reg3: u32,
}

#[derive(Debug, Clone)]
#[repr(C, align(64))]
pub(crate) struct Program {
    entropy_buffer: [u64; 16],
    instruction_buffer: [Instruction; PROGRAM_MAX_SIZE],
}

impl Default for Program {
    fn default() -> Self {
        Self {
            entropy_buffer: [0; 16],
            instruction_buffer: [Instruction::default(); PROGRAM_MAX_SIZE],
        }
    }
}

impl Program {
    pub(crate) fn entropy(&self, index: usize) -> u64 {
        self.entropy_buffer[index]
    }

    pub(crate) fn set_entropy(&mut self, index: usize, value: u64) {
        self.entropy_buffer[index] = value;
    }

    pub(crate) fn instruction(&self, pc: usize) -> &Instruction {
        &self.instruction_buffer[pc]
    }

    pub(crate) fn instruction_mut(&mut self, pc: usize) -> &mut Instruction {
        &mut self.instruction_buffer[pc]
    }

    pub(crate) fn size(flags: RandomXFlag) -> usize {
        program_size(flags)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                (self as *const Program).cast::<u8>(),
                std::mem::size_of::<Program>(),
            )
        }
    }

    pub(crate) fn as_bytes_mut(&mut self) -> &mut [u8] {
        unsafe {
            std::slice::from_raw_parts_mut(
                (self as *mut Program).cast::<u8>(),
                std::mem::size_of::<Program>(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Program;
    use crate::RandomXFlag;

    #[test]
    fn program_alignment_matches_upstream_contract() {
        assert_eq!(std::mem::size_of::<Program>() % 64, 0);
        assert_eq!(std::mem::align_of::<Program>(), 64);
    }

    #[test]
    fn program_entropy_and_instruction_access_are_stable() {
        let mut program = Program::default();
        program.set_entropy(3, 0x1234_5678_90ab_cdef);
        program.instruction_mut(0).set_imm32(0xdead_beef);

        assert_eq!(program.entropy(3), 0x1234_5678_90ab_cdef);
        assert_eq!(program.instruction(0).imm32(), 0xdead_beef);
    }

    #[test]
    fn program_size_follows_flag_v2() {
        assert_eq!(Program::size(RandomXFlag::default()), 256);
        assert_eq!(Program::size(RandomXFlag::FLAG_V2), 384);
    }
}
