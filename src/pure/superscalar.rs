use crate::pure::{blake2_generator::Blake2Generator, config::PROGRAM_COUNT, instruction::Instruction};

pub(crate) const SUPERSCALAR_MAX_SIZE: usize = 3 * super::config::SUPERSCALAR_LATENCY + 2;
const REGISTER_COUNT: usize = 8;
const REGISTER_NEEDS_DISPLACEMENT: usize = 5;
const CYCLE_MAP_SIZE: usize = super::config::SUPERSCALAR_LATENCY + 4;
const LOOK_FORWARD_CYCLES: usize = 4;
const MAX_THROWAWAY_COUNT: usize = 256;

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

pub(crate) fn generate_superscalar_program(gen: &mut Blake2Generator) -> SuperscalarProgram {
    let mut port_busy = [[ExecutionPort::NULL; 3]; CYCLE_MAP_SIZE];
    let mut registers = [RegisterInfo::default(); REGISTER_COUNT];
    let mut decode_buffer = DecoderBuffer::default();
    let mut current_instruction = SuperscalarInstruction::null();
    let mut macro_op_index = 0usize;
    let mut code_size = 0i32;
    let mut macro_op_count = 0i32;
    let mut cycle = 0usize;
    let mut dep_cycle = 0usize;
    let mut retire_cycle = 0usize;
    let mut ports_saturated = false;
    let mut program_size = 0usize;
    let mut mul_count = 0i32;
    let mut decode_cycle = 0usize;
    let mut throw_away_count = 0usize;
    let mut program = SuperscalarProgram::default();

    while decode_cycle < super::config::SUPERSCALAR_LATENCY && !ports_saturated && program_size < SUPERSCALAR_MAX_SIZE {
        decode_buffer = decode_buffer.fetch_next(current_instruction.get_type(), decode_cycle, mul_count, gen);
        let mut buffer_index = 0usize;

        while buffer_index < decode_buffer.size() {
            let top_cycle = cycle;

            if macro_op_index >= current_instruction.info().ops.len() {
                if ports_saturated || program_size >= SUPERSCALAR_MAX_SIZE {
                    break;
                }

                current_instruction.create_for_slot(
                    gen,
                    decode_buffer.counts()[buffer_index],
                    decode_buffer.index(),
                    decode_buffer.size() == buffer_index + 1,
                    buffer_index == 0,
                );
                macro_op_index = 0;
            }

            let op = current_instruction.info().ops[macro_op_index];
            let schedule_cycle = schedule_mop::<false>(op, &mut port_busy, cycle, dep_cycle);
            if schedule_cycle.is_none() {
                ports_saturated = true;
                break;
            }
            let mut schedule_cycle = schedule_cycle.unwrap();

            if macro_op_index == current_instruction.info().src_op as usize {
                let mut forward = 0usize;
                while forward < LOOK_FORWARD_CYCLES
                    && !current_instruction.select_source(schedule_cycle, &registers, gen)
                {
                    schedule_cycle += 1;
                    cycle += 1;
                    forward += 1;
                }

                if forward == LOOK_FORWARD_CYCLES {
                    if throw_away_count < MAX_THROWAWAY_COUNT {
                        throw_away_count += 1;
                        macro_op_index = current_instruction.info().ops.len();
                        continue;
                    }

                    current_instruction = SuperscalarInstruction::null();
                    break;
                }
            }

            if macro_op_index == current_instruction.info().dst_op as usize {
                let mut forward = 0usize;
                while forward < LOOK_FORWARD_CYCLES
                    && !current_instruction.select_destination(schedule_cycle, throw_away_count > 0, &registers, gen)
                {
                    schedule_cycle += 1;
                    cycle += 1;
                    forward += 1;
                }

                if forward == LOOK_FORWARD_CYCLES {
                    if throw_away_count < MAX_THROWAWAY_COUNT {
                        throw_away_count += 1;
                        macro_op_index = current_instruction.info().ops.len();
                        continue;
                    }

                    current_instruction = SuperscalarInstruction::null();
                    break;
                }
            }

            throw_away_count = 0;
            schedule_cycle = schedule_mop::<true>(op, &mut port_busy, schedule_cycle, schedule_cycle).unwrap();
            dep_cycle = schedule_cycle + op.latency as usize;

            if macro_op_index == current_instruction.info().result_op as usize {
                let dst = current_instruction.destination as usize;
                let ri = &mut registers[dst];
                retire_cycle = dep_cycle;
                ri.latency = retire_cycle;
                ri.last_op_group = current_instruction.op_group;
                ri.last_op_par = current_instruction.op_group_par;
            }

            code_size += op.size;
            buffer_index += 1;
            macro_op_index += 1;
            macro_op_count += 1;

            if schedule_cycle >= super::config::SUPERSCALAR_LATENCY {
                ports_saturated = true;
            }
            cycle = top_cycle;

            if macro_op_index >= current_instruction.info().ops.len() {
                current_instruction.write_to(program.instruction_mut(program_size));
                program_size += 1;
                if is_multiplication(current_instruction.get_type().unwrap()) {
                    mul_count += 1;
                }
            }
        }

        cycle += 1;
        decode_cycle += 1;
    }

    let ipc = if retire_cycle == 0 {
        0.0
    } else {
        macro_op_count as f64 / retire_cycle as f64
    };

    let mut asic_latencies = [0i32; REGISTER_COUNT];
    for index in 0..program_size {
        let instruction = *program.instruction(index);
        let lat_dst = asic_latencies[instruction.dst as usize] + 1;
        let lat_src = if instruction.dst != instruction.src {
            asic_latencies[instruction.src as usize] + 1
        } else {
            0
        };
        asic_latencies[instruction.dst as usize] = lat_dst.max(lat_src);
    }
    *program.asic_latencies_mut() = asic_latencies;

    let mut address_register = 0usize;
    let mut asic_latency_max = 0i32;
    for index in 0..REGISTER_COUNT {
        if program.asic_latencies()[index] > asic_latency_max {
            asic_latency_max = program.asic_latencies()[index];
            address_register = index;
        }
        program.cpu_latencies_mut()[index] = registers[index].latency as i32;
    }

    program.set_size(program_size);
    program.set_address_register(address_register);
    program.set_metrics(
        ipc,
        code_size,
        macro_op_count,
        decode_cycle as i32,
        retire_cycle as i32,
        asic_latency_max,
        mul_count,
    );
    program
}

pub(crate) fn execute_superscalar(registers: &mut [u64; 8], program: &SuperscalarProgram, reciprocals: Option<&[u64]>) {
    for index in 0..program.size() {
        let instruction = program.instruction(index);
        match instruction.opcode {
            opcode if opcode == SuperscalarInstructionType::IsubR as u8 => {
                registers[instruction.dst as usize] =
                    registers[instruction.dst as usize].wrapping_sub(registers[instruction.src as usize]);
            },
            opcode if opcode == SuperscalarInstructionType::IxorR as u8 => {
                registers[instruction.dst as usize] ^= registers[instruction.src as usize];
            },
            opcode if opcode == SuperscalarInstructionType::IaddRs as u8 => {
                registers[instruction.dst as usize] = registers[instruction.dst as usize]
                    .wrapping_add(registers[instruction.src as usize] << instruction.mod_shift());
            },
            opcode if opcode == SuperscalarInstructionType::ImulR as u8 => {
                registers[instruction.dst as usize] =
                    registers[instruction.dst as usize].wrapping_mul(registers[instruction.src as usize]);
            },
            opcode if opcode == SuperscalarInstructionType::IrorC as u8 => {
                registers[instruction.dst as usize] =
                    registers[instruction.dst as usize].rotate_right(instruction.imm32());
            },
            opcode
                if opcode == SuperscalarInstructionType::IaddC7 as u8
                    || opcode == SuperscalarInstructionType::IaddC8 as u8
                    || opcode == SuperscalarInstructionType::IaddC9 as u8 =>
            {
                registers[instruction.dst as usize] =
                    registers[instruction.dst as usize].wrapping_add(sign_extend_2s_compl(instruction.imm32()));
            },
            opcode
                if opcode == SuperscalarInstructionType::IxorC7 as u8
                    || opcode == SuperscalarInstructionType::IxorC8 as u8
                    || opcode == SuperscalarInstructionType::IxorC9 as u8 =>
            {
                registers[instruction.dst as usize] ^= sign_extend_2s_compl(instruction.imm32());
            },
            opcode if opcode == SuperscalarInstructionType::ImulhR as u8 => {
                registers[instruction.dst as usize] =
                    mulh(registers[instruction.dst as usize], registers[instruction.src as usize]);
            },
            opcode if opcode == SuperscalarInstructionType::IsmulhR as u8 => {
                registers[instruction.dst as usize] =
                    smulh(registers[instruction.dst as usize], registers[instruction.src as usize]) as u64;
            },
            opcode if opcode == SuperscalarInstructionType::ImulRcp as u8 => {
                let reciprocal = reciprocals
                    .map(|values| values[instruction.imm32() as usize])
                    .unwrap_or_else(|| crate::pure::reciprocal::reciprocal(instruction.imm32()));
                registers[instruction.dst as usize] = registers[instruction.dst as usize].wrapping_mul(reciprocal);
            },
            _ => unreachable!("invalid superscalar opcode {}", instruction.opcode),
        }
    }
}

fn is_multiplication(kind: SuperscalarInstructionType) -> bool {
    matches!(
        kind,
        SuperscalarInstructionType::ImulR
            | SuperscalarInstructionType::ImulhR
            | SuperscalarInstructionType::IsmulhR
            | SuperscalarInstructionType::ImulRcp
    )
}

#[derive(Clone, Copy)]
struct MacroOp {
    size: i32,
    latency: i32,
    uop1: u8,
    uop2: u8,
    dependent: bool,
}

impl MacroOp {
    const fn eliminated(size: i32) -> Self {
        Self {
            size,
            latency: 0,
            uop1: ExecutionPort::NULL,
            uop2: ExecutionPort::NULL,
            dependent: false,
        }
    }

    const fn simple(size: i32, latency: i32, uop1: u8) -> Self {
        Self {
            size,
            latency,
            uop1,
            uop2: ExecutionPort::NULL,
            dependent: false,
        }
    }

    const fn paired(size: i32, latency: i32, uop1: u8, uop2: u8) -> Self {
        Self {
            size,
            latency,
            uop1,
            uop2,
            dependent: false,
        }
    }

    const fn dependent(mut self) -> Self {
        self.dependent = true;
        self
    }

    fn is_simple(self) -> bool {
        self.uop2 == ExecutionPort::NULL
    }

    fn is_eliminated(self) -> bool {
        self.uop1 == ExecutionPort::NULL
    }
}

struct ExecutionPort;

impl ExecutionPort {
    const NULL: u8 = 0;
    const P0: u8 = 1;
    const P1: u8 = 2;
    const P5: u8 = 4;
    const P01: u8 = Self::P0 | Self::P1;
    const P05: u8 = Self::P0 | Self::P5;
    const P015: u8 = Self::P0 | Self::P1 | Self::P5;
}

const OP_ADD_RI: MacroOp = MacroOp::simple(7, 1, ExecutionPort::P015);
const OP_LEA_SIB: MacroOp = MacroOp::simple(4, 1, ExecutionPort::P01);
const OP_SUB_RR: MacroOp = MacroOp::simple(3, 1, ExecutionPort::P015);
const OP_IMUL_RR: MacroOp = MacroOp::simple(4, 3, ExecutionPort::P1);
const OP_IMUL_R: MacroOp = MacroOp::paired(3, 4, ExecutionPort::P1, ExecutionPort::P5);
const OP_MUL_R: MacroOp = MacroOp::paired(3, 4, ExecutionPort::P1, ExecutionPort::P5);
const OP_MOV_RR: MacroOp = MacroOp::eliminated(3);
const OP_MOV_RI64: MacroOp = MacroOp::simple(10, 1, ExecutionPort::P015);
const OP_XOR_RR: MacroOp = MacroOp::simple(3, 1, ExecutionPort::P015);
const OP_XOR_RI: MacroOp = MacroOp::simple(7, 1, ExecutionPort::P015);
const OP_ROR_RI: MacroOp = MacroOp::simple(4, 1, ExecutionPort::P05);

const ISUB_R_OPS: [MacroOp; 1] = [OP_SUB_RR];
const IXOR_R_OPS: [MacroOp; 1] = [OP_XOR_RR];
const IADD_RS_OPS: [MacroOp; 1] = [OP_LEA_SIB];
const IMUL_R_OPS: [MacroOp; 1] = [OP_IMUL_RR];
const IROR_C_OPS: [MacroOp; 1] = [OP_ROR_RI];
const IADD_C_OPS: [MacroOp; 1] = [OP_ADD_RI];
const IXOR_C_OPS: [MacroOp; 1] = [OP_XOR_RI];
const IMULH_R_OPS: [MacroOp; 3] = [OP_MOV_RR, OP_MUL_R, OP_MOV_RR];
const ISMULH_R_OPS: [MacroOp; 3] = [OP_MOV_RR, OP_IMUL_R, OP_MOV_RR];
const IMUL_RCP_OPS: [MacroOp; 2] = [OP_MOV_RI64, OP_IMUL_RR.dependent()];

#[derive(Clone, Copy)]
struct SuperscalarInstructionInfo {
    kind: Option<SuperscalarInstructionType>,
    ops: &'static [MacroOp],
    latency: i32,
    result_op: i32,
    dst_op: i32,
    src_op: i32,
}

impl SuperscalarInstructionInfo {
    const fn simple(kind: SuperscalarInstructionType, ops: &'static [MacroOp], latency: i32, src_op: i32) -> Self {
        Self {
            kind: Some(kind),
            ops,
            latency,
            result_op: 0,
            dst_op: 0,
            src_op,
        }
    }

    const fn complex(
        kind: SuperscalarInstructionType,
        ops: &'static [MacroOp],
        latency: i32,
        result_op: i32,
        dst_op: i32,
        src_op: i32,
    ) -> Self {
        Self {
            kind: Some(kind),
            ops,
            latency,
            result_op,
            dst_op,
            src_op,
        }
    }

    const fn nop() -> Self {
        Self {
            kind: None,
            ops: &[],
            latency: 0,
            result_op: 0,
            dst_op: 0,
            src_op: -1,
        }
    }
}

const INFO_ISUB_R: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IsubR, &ISUB_R_OPS, 1, 0);
const INFO_IXOR_R: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IxorR, &IXOR_R_OPS, 1, 0);
const INFO_IADD_RS: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IaddRs, &IADD_RS_OPS, 1, 0);
const INFO_IMUL_R: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::ImulR, &IMUL_R_OPS, 3, 0);
const INFO_IROR_C: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IrorC, &IROR_C_OPS, 1, -1);
const INFO_IADD_C7: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IaddC7, &IADD_C_OPS, 1, -1);
const INFO_IXOR_C7: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IxorC7, &IXOR_C_OPS, 1, -1);
const INFO_IADD_C8: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IaddC8, &IADD_C_OPS, 1, -1);
const INFO_IXOR_C8: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IxorC8, &IXOR_C_OPS, 1, -1);
const INFO_IADD_C9: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IaddC9, &IADD_C_OPS, 1, -1);
const INFO_IXOR_C9: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::simple(SuperscalarInstructionType::IxorC9, &IXOR_C_OPS, 1, -1);
const INFO_IMULH_R: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::complex(SuperscalarInstructionType::ImulhR, &IMULH_R_OPS, 4, 1, 0, 1);
const INFO_ISMULH_R: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::complex(SuperscalarInstructionType::IsmulhR, &ISMULH_R_OPS, 4, 1, 0, 1);
const INFO_IMUL_RCP: SuperscalarInstructionInfo =
    SuperscalarInstructionInfo::complex(SuperscalarInstructionType::ImulRcp, &IMUL_RCP_OPS, 4, 1, 1, -1);
const INFO_NOP: SuperscalarInstructionInfo = SuperscalarInstructionInfo::nop();

const BUFFER_484: [i32; 3] = [4, 8, 4];
const BUFFER_7333: [i32; 4] = [7, 3, 3, 3];
const BUFFER_3733: [i32; 4] = [3, 7, 3, 3];
const BUFFER_493: [i32; 3] = [4, 9, 3];
const BUFFER_4444: [i32; 4] = [4, 4, 4, 4];
const BUFFER_3310: [i32; 3] = [3, 3, 10];

#[derive(Clone, Copy)]
struct DecoderBuffer {
    index: i32,
    counts: &'static [i32],
}

impl DecoderBuffer {
    const fn default() -> Self {
        Self { index: -1, counts: &[] }
    }

    const fn new(index: i32, counts: &'static [i32]) -> Self {
        Self { index, counts }
    }

    fn counts(self) -> &'static [i32] {
        self.counts
    }

    fn index(self) -> i32 {
        self.index
    }

    fn size(self) -> usize {
        self.counts.len()
    }

    fn fetch_next(
        self,
        instruction_type: Option<SuperscalarInstructionType>,
        cycle: usize,
        mul_count: i32,
        gen: &mut Blake2Generator,
    ) -> Self {
        if matches!(
            instruction_type,
            Some(SuperscalarInstructionType::ImulhR | SuperscalarInstructionType::IsmulhR)
        ) {
            return Self::new(5, &BUFFER_3310);
        }

        if mul_count < cycle as i32 + 1 {
            return Self::new(4, &BUFFER_4444);
        }

        if matches!(instruction_type, Some(SuperscalarInstructionType::ImulRcp)) {
            return if gen.next_byte() & 1 == 0 {
                Self::new(3, &BUFFER_493)
            } else {
                Self::new(0, &BUFFER_484)
            };
        }

        match gen.next_byte() & 3 {
            0 => Self::new(0, &BUFFER_484),
            1 => Self::new(1, &BUFFER_7333),
            2 => Self::new(2, &BUFFER_3733),
            _ => Self::new(3, &BUFFER_493),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RegisterInfo {
    latency: usize,
    last_op_group: Option<SuperscalarInstructionType>,
    last_op_par: i32,
}

impl Default for RegisterInfo {
    fn default() -> Self {
        Self {
            latency: 0,
            last_op_group: None,
            last_op_par: -1,
        }
    }
}

#[derive(Clone, Copy)]
struct SuperscalarInstruction {
    info: &'static SuperscalarInstructionInfo,
    source: i32,
    destination: i32,
    mod_: u8,
    imm32: u32,
    op_group: Option<SuperscalarInstructionType>,
    op_group_par: i32,
    can_reuse: bool,
    group_par_is_source: bool,
}

impl SuperscalarInstruction {
    const fn null() -> Self {
        Self {
            info: &INFO_NOP,
            source: -1,
            destination: -1,
            mod_: 0,
            imm32: 0,
            op_group: None,
            op_group_par: -1,
            can_reuse: false,
            group_par_is_source: false,
        }
    }

    fn info(&self) -> &'static SuperscalarInstructionInfo {
        self.info
    }

    fn get_type(&self) -> Option<SuperscalarInstructionType> {
        self.info.kind
    }

    fn write_to(&self, instruction: &mut Instruction) {
        instruction.opcode = self.get_type().unwrap() as u8;
        instruction.dst = self.destination as u8;
        instruction.src = if self.source >= 0 {
            self.source as u8
        } else {
            self.destination as u8
        };
        instruction.mod_ = self.mod_;
        instruction.set_imm32(self.imm32);
    }

    fn create_for_slot(
        &mut self,
        gen: &mut Blake2Generator,
        slot_size: i32,
        fetch_type: i32,
        is_last: bool,
        _is_first: bool,
    ) {
        let info = match slot_size {
            3 if is_last => {
                let choices = [&INFO_ISUB_R, &INFO_IXOR_R, &INFO_IMULH_R, &INFO_ISMULH_R];
                choices[(gen.next_byte() & 3) as usize]
            },
            3 => {
                let choices = [&INFO_ISUB_R, &INFO_IXOR_R];
                choices[(gen.next_byte() & 1) as usize]
            },
            4 if fetch_type == 4 && !is_last => &INFO_IMUL_R,
            4 => {
                let choices = [&INFO_IROR_C, &INFO_IADD_RS];
                choices[(gen.next_byte() & 1) as usize]
            },
            7 => {
                let choices = [&INFO_IXOR_C7, &INFO_IADD_C7];
                choices[(gen.next_byte() & 1) as usize]
            },
            8 => {
                let choices = [&INFO_IXOR_C8, &INFO_IADD_C8];
                choices[(gen.next_byte() & 1) as usize]
            },
            9 => {
                let choices = [&INFO_IXOR_C9, &INFO_IADD_C9];
                choices[(gen.next_byte() & 1) as usize]
            },
            10 => &INFO_IMUL_RCP,
            _ => unreachable!("invalid superscalar slot size {}", slot_size),
        };

        self.create(info, gen);
    }

    fn create(&mut self, info: &'static SuperscalarInstructionInfo, gen: &mut Blake2Generator) {
        *self = Self::null();
        self.info = info;

        match info.kind {
            Some(SuperscalarInstructionType::IsubR) => {
                self.op_group = Some(SuperscalarInstructionType::IaddRs);
                self.group_par_is_source = true;
            },
            Some(SuperscalarInstructionType::IxorR) => {
                self.op_group = Some(SuperscalarInstructionType::IxorR);
                self.group_par_is_source = true;
            },
            Some(SuperscalarInstructionType::IaddRs) => {
                self.mod_ = gen.next_byte();
                self.op_group = Some(SuperscalarInstructionType::IaddRs);
                self.group_par_is_source = true;
            },
            Some(SuperscalarInstructionType::ImulR) => {
                self.op_group = Some(SuperscalarInstructionType::ImulR);
                self.group_par_is_source = true;
            },
            Some(SuperscalarInstructionType::IrorC) => {
                while self.imm32 == 0 {
                    self.imm32 = u32::from(gen.next_byte() & 63);
                }
                self.op_group = Some(SuperscalarInstructionType::IrorC);
                self.op_group_par = -1;
            },
            Some(
                SuperscalarInstructionType::IaddC7
                | SuperscalarInstructionType::IaddC8
                | SuperscalarInstructionType::IaddC9,
            ) => {
                self.imm32 = gen.next_u32();
                self.op_group = Some(SuperscalarInstructionType::IaddC7);
                self.op_group_par = -1;
            },
            Some(
                SuperscalarInstructionType::IxorC7
                | SuperscalarInstructionType::IxorC8
                | SuperscalarInstructionType::IxorC9,
            ) => {
                self.imm32 = gen.next_u32();
                self.op_group = Some(SuperscalarInstructionType::IxorC7);
                self.op_group_par = -1;
            },
            Some(SuperscalarInstructionType::ImulhR) => {
                self.can_reuse = true;
                self.op_group = Some(SuperscalarInstructionType::ImulhR);
                self.op_group_par = gen.next_u32() as i32;
            },
            Some(SuperscalarInstructionType::IsmulhR) => {
                self.can_reuse = true;
                self.op_group = Some(SuperscalarInstructionType::IsmulhR);
                self.op_group_par = gen.next_u32() as i32;
            },
            Some(SuperscalarInstructionType::ImulRcp) => {
                loop {
                    self.imm32 = gen.next_u32();
                    if !self.imm32.is_power_of_two() && self.imm32 != 0 {
                        break;
                    }
                }
                self.op_group = Some(SuperscalarInstructionType::ImulRcp);
                self.op_group_par = -1;
            },
            None => {},
        }
    }

    fn select_destination(
        &mut self,
        cycle: usize,
        allow_chained_mul: bool,
        registers: &[RegisterInfo; REGISTER_COUNT],
        gen: &mut Blake2Generator,
    ) -> bool {
        let mut available = Vec::new();
        for (index, register) in registers.iter().enumerate() {
            if register.latency <= cycle
                && (self.can_reuse || index as i32 != self.source)
                && (allow_chained_mul
                    || self.op_group != Some(SuperscalarInstructionType::ImulR)
                    || register.last_op_group != Some(SuperscalarInstructionType::ImulR))
                && (register.last_op_group != self.op_group || register.last_op_par != self.op_group_par)
                && (self.info.kind != Some(SuperscalarInstructionType::IaddRs) || index != REGISTER_NEEDS_DISPLACEMENT)
            {
                available.push(index as i32);
            }
        }

        if let Some(reg) = select_register(&available, gen) {
            self.destination = reg;
            true
        } else {
            false
        }
    }

    fn select_source(
        &mut self,
        cycle: usize,
        registers: &[RegisterInfo; REGISTER_COUNT],
        gen: &mut Blake2Generator,
    ) -> bool {
        let mut available = Vec::new();
        for (index, register) in registers.iter().enumerate() {
            if register.latency <= cycle {
                available.push(index as i32);
            }
        }

        if available.len() == 2
            && self.info.kind == Some(SuperscalarInstructionType::IaddRs)
            && available.contains(&(REGISTER_NEEDS_DISPLACEMENT as i32))
        {
            self.source = REGISTER_NEEDS_DISPLACEMENT as i32;
            self.op_group_par = self.source;
            return true;
        }

        if let Some(reg) = select_register(&available, gen) {
            self.source = reg;
            if self.group_par_is_source {
                self.op_group_par = reg;
            }
            true
        } else {
            false
        }
    }
}

fn select_register(available: &[i32], gen: &mut Blake2Generator) -> Option<i32> {
    if available.is_empty() {
        return None;
    }
    let index = if available.len() > 1 {
        (gen.next_u32() as usize) % available.len()
    } else {
        0
    };
    Some(available[index])
}

fn schedule_mop<const COMMIT: bool>(
    op: MacroOp,
    port_busy: &mut [[u8; 3]; CYCLE_MAP_SIZE],
    mut cycle: usize,
    dep_cycle: usize,
) -> Option<usize> {
    if op.dependent {
        cycle = cycle.max(dep_cycle);
    }
    if op.is_eliminated() {
        return Some(cycle);
    }
    if op.is_simple() {
        return schedule_uop::<COMMIT>(op.uop1, port_busy, cycle);
    }

    while cycle < CYCLE_MAP_SIZE {
        let cycle1 = schedule_uop::<false>(op.uop1, port_busy, cycle);
        let cycle2 = schedule_uop::<false>(op.uop2, port_busy, cycle);
        if let (Some(c1), Some(c2)) = (cycle1, cycle2) {
            if c1 == c2 {
                if COMMIT {
                    schedule_uop::<true>(op.uop1, port_busy, c1);
                    schedule_uop::<true>(op.uop2, port_busy, c2);
                }
                return Some(c1);
            }
        }
        cycle += 1;
    }
    None
}

fn schedule_uop<const COMMIT: bool>(
    uop: u8,
    port_busy: &mut [[u8; 3]; CYCLE_MAP_SIZE],
    mut cycle: usize,
) -> Option<usize> {
    while cycle < CYCLE_MAP_SIZE {
        if (uop & ExecutionPort::P5) != 0 && port_busy[cycle][2] == ExecutionPort::NULL {
            if COMMIT {
                port_busy[cycle][2] = uop;
            }
            return Some(cycle);
        }
        if (uop & ExecutionPort::P0) != 0 && port_busy[cycle][0] == ExecutionPort::NULL {
            if COMMIT {
                port_busy[cycle][0] = uop;
            }
            return Some(cycle);
        }
        if (uop & ExecutionPort::P1) != 0 && port_busy[cycle][1] == ExecutionPort::NULL {
            if COMMIT {
                port_busy[cycle][1] = uop;
            }
            return Some(cycle);
        }
        cycle += 1;
    }
    None
}

fn sign_extend_2s_compl(value: u32) -> u64 {
    ((value as i32) as i64) as u64
}

fn mulh(left: u64, right: u64) -> u64 {
    ((left as u128 * right as u128) >> 64) as u64
}

fn smulh(left: u64, right: u64) -> i64 {
    (((left as i64) as i128 * (right as i64) as i128) >> 64) as i64
}

#[cfg(test)]
mod tests {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    use super::{generate_superscalar_program, SuperscalarInstructionType};
    use crate::pure::{blake2_generator::Blake2Generator, cache::PureCache};

    fn hash_program_instructions(program: &super::SuperscalarProgram) -> String {
        let mut hasher = Blake2bVar::new(32).unwrap();
        for index in 0..program.size() {
            let instruction = program.instruction(index);
            hasher.update(&[instruction.opcode, instruction.dst, instruction.src, instruction.mod_]);
            hasher.update(&instruction.imm32().to_le_bytes());
        }

        let mut output = [0u8; 32];
        hasher.finalize_variable(&mut output).unwrap();
        hex::encode(output)
    }

    #[test]
    fn superscalar_generator_matches_upstream_reference_hashes() {
        let key = b"test key 000";
        let mut generator = Blake2Generator::new(key);
        let references = [
            "d3a4a6623738756f77e6104469102f082eff2a3e60be7ad696285ef7dfc72a61",
            "f5e7e0bbc7e93c609003d6359208688070afb4a77165a552ff7be63b38dfbc86",
            "85ed8b11734de5b3e9836641413a8f36e99e89694f419c8cd25c3f3f16c40c5a",
            "5dd956292cf5d5704ad99e362d70098b2777b2a1730520be52f772ca48cd3bc0",
            "6f14018ca7d519e9b48d91af094c0f2d7e12e93af0228782671a8640092af9e5",
            "134be097c92e2c45a92f23208cacd89e4ce51f1009a0b900dbe83b38de11d791",
            "268f9392c20c6e31371a5131f82bd7713d3910075f2f0468baafaa1abd2f3187",
            "c668a05fd909714ed4a91e8d96d67b17e44329e88bc71e0672b529a3fc16be47",
            "99739351315840963011e4c5d8e90ad0bfed3facdcb713fe8f7138fbf01c4c94",
            "14ab53d61880471f66e80183968d97effd5492b406876060e595fcf9682f9295",
        ];

        for reference in references {
            let program = generate_superscalar_program(&mut generator);
            assert_eq!(hash_program_instructions(&program), reference);
        }
    }

    #[test]
    fn pure_cache_collects_reciprocals_and_rewrites_imul_rcp_operands() {
        let key = b"test key 000";
        let mut generator = Blake2Generator::new(key);
        let mut unpatched_immediates = Vec::new();

        for _ in 0..crate::pure::config::PROGRAM_COUNT {
            let program = generate_superscalar_program(&mut generator);
            for index in 0..program.size() {
                let instruction = program.instruction(index);
                if instruction.opcode == SuperscalarInstructionType::ImulRcp as u8 {
                    unpatched_immediates.push(instruction.imm32());
                }
            }
        }

        let cache = PureCache::new(crate::RandomXFlag::default(), key).unwrap();
        assert_eq!(cache.reciprocal_cache().len(), unpatched_immediates.len());

        let mut patched_indices = Vec::new();
        for program in cache.programs() {
            for index in 0..program.size() {
                let instruction = program.instruction(index);
                if instruction.opcode == SuperscalarInstructionType::ImulRcp as u8 {
                    patched_indices.push(instruction.imm32() as usize);
                }
            }
        }

        for (index, divisor) in unpatched_immediates.into_iter().enumerate() {
            assert_eq!(patched_indices[index], index);
            assert_eq!(
                cache.reciprocal_cache()[index],
                crate::pure::reciprocal::reciprocal(divisor)
            );
        }
    }
}
