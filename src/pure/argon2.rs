use std::convert::TryInto;

use blake2::{
    digest::{Update, VariableOutput},
    Blake2b512, Blake2bVar, Digest,
};

use crate::{
    pure::config::{ARGON_ITERATIONS, ARGON_LANES, ARGON_MEMORY_KIB, ARGON_SALT},
    RandomXError,
};

pub(crate) const ARGON2_SYNC_POINTS: u32 = 4;
pub(crate) const ARGON2_BLOCK_SIZE: usize = 1024;
pub(crate) const ARGON2_QWORDS_IN_BLOCK: usize = ARGON2_BLOCK_SIZE / std::mem::size_of::<u64>();

const ARGON2_PREHASH_DIGEST_LENGTH: usize = 64;
const ARGON2_PREHASH_SEED_LENGTH: usize = 72;
const ARGON2_VERSION_NUMBER: u32 = 0x13;

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct ArgonBlock {
    words: [u64; ARGON2_QWORDS_IN_BLOCK],
}

impl Default for ArgonBlock {
    fn default() -> Self {
        Self {
            words: [0; ARGON2_QWORDS_IN_BLOCK],
        }
    }
}

impl ArgonBlock {
    fn from_bytes(bytes: &[u8]) -> Self {
        debug_assert_eq!(bytes.len(), ARGON2_BLOCK_SIZE);

        let mut words = [0u64; ARGON2_QWORDS_IN_BLOCK];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(std::mem::size_of::<u64>())) {
            *word = u64::from_le_bytes(chunk.try_into().unwrap());
        }

        Self { words }
    }

    pub(crate) fn words(&self) -> &[u64; ARGON2_QWORDS_IN_BLOCK] {
        &self.words
    }

    pub(crate) fn words_mut(&mut self) -> &mut [u64; ARGON2_QWORDS_IN_BLOCK] {
        &mut self.words
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArgonMemory {
    blocks: Vec<ArgonBlock>,
}

impl ArgonMemory {
    pub(crate) fn new() -> Self {
        Self {
            blocks: vec![ArgonBlock::default(); ARGON_MEMORY_KIB as usize],
        }
    }

    pub(crate) fn blocks(&self) -> &[ArgonBlock] {
        &self.blocks
    }

    pub(crate) fn block(&self, index: usize) -> &ArgonBlock {
        &self.blocks[index]
    }

    pub(crate) fn block_mut(&mut self, index: usize) -> &mut ArgonBlock {
        &mut self.blocks[index]
    }

    pub(crate) fn blocks_mut(&mut self) -> &mut [ArgonBlock] {
        &mut self.blocks
    }

    pub(crate) fn line_words(&self, line_index: usize) -> [u64; 8] {
        let block_index = line_index / 16;
        let word_index = (line_index % 16) * 8;
        let mut words = [0u64; 8];
        words.copy_from_slice(&self.blocks[block_index].words[word_index..word_index + 8]);
        words
    }

    pub(crate) fn to_le_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.blocks.len() * ARGON2_BLOCK_SIZE);
        for block in &self.blocks {
            for word in block.words {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        }
        bytes
    }

    pub(crate) fn as_le_bytes(&self) -> &[u8] {
        let len = self.blocks.len() * ARGON2_BLOCK_SIZE;
        unsafe { std::slice::from_raw_parts(self.blocks.as_ptr().cast::<u8>(), len) }
    }
}

#[derive(Debug, Clone, Copy)]
struct ArgonPosition {
    pass: u32,
    lane: u32,
    slice: u8,
    index: u32,
}

#[derive(Debug, Clone, Copy)]
struct ArgonInstance {
    version: u32,
    passes: u32,
    memory_blocks: u32,
    segment_length: u32,
    lane_length: u32,
    lanes: u32,
}

pub(crate) fn initialize_argon_memory(key: &[u8]) -> Result<ArgonMemory, RandomXError> {
    if key.is_empty() {
        return Err(RandomXError::ParameterError("key is empty".to_string()));
    }

    let memory_blocks = ARGON_MEMORY_KIB;
    let segment_length = memory_blocks / (ARGON_LANES * ARGON2_SYNC_POINTS);
    let lane_length = segment_length * ARGON2_SYNC_POINTS;
    let instance = ArgonInstance {
        version: ARGON2_VERSION_NUMBER,
        passes: ARGON_ITERATIONS,
        memory_blocks,
        segment_length,
        lane_length,
        lanes: ARGON_LANES,
    };

    let mut memory = ArgonMemory::new();
    initialize_first_blocks(&mut memory, &instance, key);

    for pass in 0..instance.passes {
        for slice in 0..ARGON2_SYNC_POINTS {
            for lane in 0..instance.lanes {
                fill_segment(
                    &mut memory,
                    &instance,
                    ArgonPosition {
                        pass,
                        lane,
                        slice: slice as u8,
                        index: 0,
                    },
                );
            }
        }
    }

    Ok(memory)
}

fn initialize_first_blocks(memory: &mut ArgonMemory, instance: &ArgonInstance, key: &[u8]) {
    let mut blockhash = [0u8; ARGON2_PREHASH_SEED_LENGTH];
    initial_hash(&mut blockhash, key);

    for lane in 0..instance.lanes {
        store_u32(
            &mut blockhash[ARGON2_PREHASH_DIGEST_LENGTH..ARGON2_PREHASH_DIGEST_LENGTH + 4],
            0,
        );
        store_u32(&mut blockhash[ARGON2_PREHASH_DIGEST_LENGTH + 4..], lane);
        let first_block = blake2b_long(ARGON2_BLOCK_SIZE, &blockhash);
        *memory.block_mut((lane * instance.lane_length) as usize) = ArgonBlock::from_bytes(&first_block);

        store_u32(
            &mut blockhash[ARGON2_PREHASH_DIGEST_LENGTH..ARGON2_PREHASH_DIGEST_LENGTH + 4],
            1,
        );
        let second_block = blake2b_long(ARGON2_BLOCK_SIZE, &blockhash);
        *memory.block_mut((lane * instance.lane_length + 1) as usize) = ArgonBlock::from_bytes(&second_block);
    }
}

fn initial_hash(blockhash: &mut [u8; ARGON2_PREHASH_SEED_LENGTH], key: &[u8]) {
    let mut hasher = Blake2bVar::new(ARGON2_PREHASH_DIGEST_LENGTH).unwrap();
    let empty = [];

    hasher.update(&ARGON_LANES.to_le_bytes());
    hasher.update(&0u32.to_le_bytes());
    hasher.update(&ARGON_MEMORY_KIB.to_le_bytes());
    hasher.update(&ARGON_ITERATIONS.to_le_bytes());
    hasher.update(&ARGON2_VERSION_NUMBER.to_le_bytes());
    hasher.update(&0u32.to_le_bytes());
    hasher.update(&(key.len() as u32).to_le_bytes());
    hasher.update(key);
    hasher.update(&(ARGON_SALT.len() as u32).to_le_bytes());
    hasher.update(ARGON_SALT);
    hasher.update(&(empty.len() as u32).to_le_bytes());
    hasher.update(&empty);
    hasher.update(&(empty.len() as u32).to_le_bytes());
    hasher.update(&empty);
    hasher
        .finalize_variable(&mut blockhash[..ARGON2_PREHASH_DIGEST_LENGTH])
        .unwrap();
}

fn fill_segment(memory: &mut ArgonMemory, instance: &ArgonInstance, mut position: ArgonPosition) {
    let starting_index = if position.pass == 0 && position.slice == 0 {
        2
    } else {
        0
    };
    let mut curr_offset =
        position.lane * instance.lane_length + u32::from(position.slice) * instance.segment_length + starting_index;
    let mut prev_offset = if curr_offset % instance.lane_length == 0 {
        curr_offset + instance.lane_length - 1
    } else {
        curr_offset - 1
    };

    for i in starting_index..instance.segment_length {
        if curr_offset % instance.lane_length == 1 {
            prev_offset = curr_offset - 1;
        }

        let pseudo_rand = memory.block(prev_offset as usize).words()[0];
        let mut ref_lane = ((pseudo_rand >> 32) as u32) % instance.lanes;
        if position.pass == 0 && position.slice == 0 {
            ref_lane = position.lane;
        }

        position.index = i;
        let ref_index = index_alpha(instance, &position, pseudo_rand as u32, ref_lane == position.lane);
        let ref_offset = instance.lane_length * ref_lane + ref_index;
        let with_xor = position.pass != 0 && instance.version != 0x10;

        let prev_block = memory.block(prev_offset as usize).clone();
        let ref_block = memory.block(ref_offset as usize).clone();
        let next_block = memory.block_mut(curr_offset as usize);
        fill_block(&prev_block, &ref_block, next_block, with_xor);

        curr_offset += 1;
        prev_offset += 1;
    }
}

fn index_alpha(instance: &ArgonInstance, position: &ArgonPosition, pseudo_rand: u32, same_lane: bool) -> u32 {
    let reference_area_size = if position.pass == 0 {
        if position.slice == 0 {
            position.index.wrapping_sub(1)
        } else if same_lane {
            u32::from(position.slice) * instance.segment_length + position.index - 1
        } else {
            (u32::from(position.slice) * instance.segment_length).wrapping_add(if position.index == 0 {
                u32::MAX
            } else {
                0
            })
        }
    } else if same_lane {
        instance.lane_length - instance.segment_length + position.index - 1
    } else {
        (instance.lane_length - instance.segment_length).wrapping_add(if position.index == 0 { u32::MAX } else { 0 })
    };

    let mut relative_position = u64::from(pseudo_rand);
    relative_position = (relative_position * relative_position) >> 32;
    relative_position =
        u64::from(reference_area_size - 1) - ((u64::from(reference_area_size) * relative_position) >> 32);

    let start_position = if position.pass != 0 {
        if u32::from(position.slice) == ARGON2_SYNC_POINTS - 1 {
            0
        } else {
            (u32::from(position.slice) + 1) * instance.segment_length
        }
    } else {
        0
    };

    (start_position + relative_position as u32) % instance.lane_length
}

fn fill_block(prev_block: &ArgonBlock, ref_block: &ArgonBlock, next_block: &mut ArgonBlock, with_xor: bool) {
    let mut block_r = *ref_block.words();
    xor_words(&mut block_r, prev_block.words());
    let mut block_tmp = block_r;
    if with_xor {
        xor_words(&mut block_tmp, next_block.words());
    }

    for chunk in block_r.chunks_mut(16) {
        apply_blake2_round(chunk);
    }

    for row in 0..8 {
        let mut words = [0u64; 16];
        let indices = row_indices(row);
        for (slot, index) in indices.iter().enumerate() {
            words[slot] = block_r[*index];
        }
        apply_blake2_round(&mut words);
        let indices = row_indices(row);
        for (slot, index) in indices.iter().enumerate() {
            block_r[*index] = words[slot];
        }
    }

    let next_words = next_block.words_mut();
    next_words.copy_from_slice(&block_tmp);
    xor_words(next_words, &block_r);
}

fn xor_words(dst: &mut [u64], src: &[u64]) {
    for (left, right) in dst.iter_mut().zip(src) {
        *left ^= *right;
    }
}

fn row_indices(row: usize) -> [usize; 16] {
    [
        2 * row,
        2 * row + 1,
        2 * row + 16,
        2 * row + 17,
        2 * row + 32,
        2 * row + 33,
        2 * row + 48,
        2 * row + 49,
        2 * row + 64,
        2 * row + 65,
        2 * row + 80,
        2 * row + 81,
        2 * row + 96,
        2 * row + 97,
        2 * row + 112,
        2 * row + 113,
    ]
}

fn apply_blake2_round(words: &mut [u64]) {
    debug_assert_eq!(words.len(), 16);

    apply_g(words, 0, 4, 8, 12);
    apply_g(words, 1, 5, 9, 13);
    apply_g(words, 2, 6, 10, 14);
    apply_g(words, 3, 7, 11, 15);
    apply_g(words, 0, 5, 10, 15);
    apply_g(words, 1, 6, 11, 12);
    apply_g(words, 2, 7, 8, 13);
    apply_g(words, 3, 4, 9, 14);
}

fn apply_g(words: &mut [u64], a: usize, b: usize, c: usize, d: usize) {
    let mut va = words[a];
    let mut vb = words[b];
    let mut vc = words[c];
    let mut vd = words[d];

    va = fbla_mka(va, vb);
    vd = (vd ^ va).rotate_right(32);
    vc = fbla_mka(vc, vd);
    vb = (vb ^ vc).rotate_right(24);
    va = fbla_mka(va, vb);
    vd = (vd ^ va).rotate_right(16);
    vc = fbla_mka(vc, vd);
    vb = (vb ^ vc).rotate_right(63);

    words[a] = va;
    words[b] = vb;
    words[c] = vc;
    words[d] = vd;
}

fn fbla_mka(x: u64, y: u64) -> u64 {
    let xy = (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    x.wrapping_add(y).wrapping_add(xy.wrapping_mul(2))
}

fn store_u32(dst: &mut [u8], value: u32) {
    dst.copy_from_slice(&value.to_le_bytes());
}

fn blake2b_long(outlen: usize, input: &[u8]) -> Vec<u8> {
    let outlen_bytes = (outlen as u32).to_le_bytes();
    if outlen <= 64 {
        let mut hasher = Blake2bVar::new(outlen).unwrap();
        hasher.update(&outlen_bytes);
        hasher.update(input);
        let mut out = vec![0u8; outlen];
        hasher.finalize_variable(&mut out).unwrap();
        return out;
    }

    let mut initial = Blake2b512::new();
    Digest::update(&mut initial, &outlen_bytes);
    Digest::update(&mut initial, input);
    let mut out_buffer: [u8; 64] = initial.finalize().into();
    let mut output = Vec::with_capacity(outlen);
    output.extend_from_slice(&out_buffer[..32]);
    let mut to_produce = outlen - 32;

    while to_produce > 64 {
        out_buffer = Blake2b512::digest(out_buffer).into();
        output.extend_from_slice(&out_buffer[..32]);
        to_produce -= 32;
    }

    let mut tail_hasher = Blake2bVar::new(to_produce).unwrap();
    tail_hasher.update(&out_buffer);
    let mut tail = vec![0u8; to_produce];
    tail_hasher.finalize_variable(&mut tail).unwrap();
    output.extend_from_slice(&tail);
    output
}
