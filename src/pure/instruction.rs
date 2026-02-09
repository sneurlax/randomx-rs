#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum InstructionType {
    IaddRs = 0,
    IaddM = 1,
    IsubR = 2,
    IsubM = 3,
    ImulR = 4,
    ImulM = 5,
    ImulhR = 6,
    ImulhM = 7,
    IsmulhR = 8,
    IsmulhM = 9,
    ImulRcp = 10,
    InegR = 11,
    IxorR = 12,
    IxorM = 13,
    IrorR = 14,
    IrolR = 15,
    IswapR = 16,
    FswapR = 17,
    FaddR = 18,
    FaddM = 19,
    FsubR = 20,
    FsubM = 21,
    FscalR = 22,
    FmulR = 23,
    FdivM = 24,
    FsqrtR = 25,
    Cbranch = 26,
    Cfround = 27,
    Istore = 28,
    Nop = 29,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub(crate) struct Instruction {
    pub(crate) opcode: u8,
    pub(crate) dst: u8,
    pub(crate) src: u8,
    pub(crate) mod_: u8,
    imm32: [u8; 4],
}

impl Instruction {
    pub(crate) fn imm32(&self) -> u32 {
        u32::from_le_bytes(self.imm32)
    }

    pub(crate) fn set_imm32(&mut self, value: u32) {
        self.imm32 = value.to_le_bytes();
    }

    pub(crate) fn mod_mem(&self) -> u8 {
        self.mod_ % 4
    }

    pub(crate) fn mod_shift(&self) -> u8 {
        (self.mod_ >> 2) % 4
    }

    pub(crate) fn mod_cond(&self) -> u8 {
        self.mod_ >> 4
    }
}

#[cfg(test)]
mod tests {
    use super::{Instruction, InstructionType};

    #[test]
    fn instruction_layout_matches_upstream_size() {
        assert_eq!(std::mem::size_of::<Instruction>(), 8);
    }

    #[test]
    fn instruction_imm32_round_trip_is_little_endian() {
        let mut instruction = Instruction::default();
        instruction.set_imm32(0x7856_3412);
        assert_eq!(instruction.imm32(), 0x7856_3412);
    }

    #[test]
    fn instruction_mod_helpers_match_upstream_bit_layout() {
        let instruction = Instruction {
            mod_: 0b1011_0110,
            ..Instruction::default()
        };

        assert_eq!(instruction.mod_mem(), 2);
        assert_eq!(instruction.mod_shift(), 1);
        assert_eq!(instruction.mod_cond(), 0b1011);
    }

    #[test]
    fn instruction_type_values_match_upstream_ordering() {
        assert_eq!(InstructionType::IaddRs as u16, 0);
        assert_eq!(InstructionType::ImulRcp as u16, 10);
        assert_eq!(InstructionType::Cfround as u16, 27);
        assert_eq!(InstructionType::Nop as u16, 29);
    }
}
