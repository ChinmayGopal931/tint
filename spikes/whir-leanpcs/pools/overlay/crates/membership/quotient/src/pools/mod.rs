// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0). The Keccak sponge, the adder and the
// path ordering are adapted from the Tint transfer circuit beside this module (`tint.rs`). Synthetic inputs only.
// Not audited.
//! Three deployed privacy protocols' circuits rebuilt on the one-gate binary circuit builder
//! ([`crate::circuit::Builder`]), with Keccak-256 in place of every circuit-friendly or curve-based hash:
//!
//! - [`tornado`]: Tornado Cash's withdrawal;
//! - [`railgun`]: RAILGUN's join-split transfer;
//! - [`privacy_pools`]: the Privacy Pools withdrawal.
//!
//! **Values.** Every field element of an original circuit becomes a 32-byte word ([`Word`]), an integer big-endian
//! in its word, as the EVM lays out a `uint256`. Where the original range-checks a value to `k` bits
//! (`Num2Bits(k)`), only its low `k` bits are free inputs and the rest of the word is the constant zero, so the
//! range holds by construction. A free input bit is a row whose gate forces `0` or `1`.
//!
//! **Hashes.** One Keccak-256 call for each hash call of the original, over the original's inputs in the original's
//! order, each a word (Tornado's Pedersen hashes: over the same bytes the original hashes). A call of up to 135
//! bytes is one Keccak-f permutation, a longer one two.
//!
//! **Public values.** The prover's statement is two public 32-byte values, `(y, root)`
//! ([`crate::statement::Statement`]). `root` is the Merkle root the circuit computes from the spent note. `y` is the
//! Keccak-256 of every public signal of the original, in the original's order, each a word, which the contract
//! recomputes from its calldata. An equality the original enforces between a public signal and a computed value
//! therefore holds by construction: the computed value is what is hashed.
//!
//! **Checks.** The builder has no constraint that fails: a row only computes. A check that is not an equality with
//! a public signal (a balance, an inequality, a second input's root) is a wire that must be zero; the OR of those
//! wires is the low bit of one last byte of `y`'s preimage, which the contract hashes as zero
//! ([`Cs::require_zero`]). A witness that breaks a check still fills the circuit, but the `y` it reaches is not the
//! one the contract computes.

use primitives::hash::{STATE_LANES, hash as keccak256};

use crate::circuit::{
    Builder, Circuit, PUBLIC_WORDS, RANDOM_ROWS, Src, WORD_BITS, anchor_cell, anchor_values, public_words, read,
};
use crate::protocol::MIN_LOG_ROWS;
use crate::statement::Statement;

pub mod privacy_pools;
pub mod railgun;
pub mod tornado;
pub mod trees;

/// The bytes Keccak-256 absorbs in one permutation.
pub const RATE: usize = 136;

/// A 32-byte value. An integer is big-endian in its word.
pub type Word = [u8; 32];

/// Keccak-256 of the concatenation of `parts`.
pub fn h(parts: &[&[u8]]) -> Word {
    keccak256(&parts.concat())
}

/// The word of an integer below `2^128`.
pub fn word_of(value: u128) -> Word {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

/// The permutations of one Keccak-256 call on `bytes` bytes.
pub const fn permutations_of(bytes: usize) -> usize {
    bytes / RATE + 1
}

/// The message bits (bit `i` is bit `i % 8` of byte `i / 8`) of the word whose integer has the bits `le`, least
/// significant first. The bits `le` does not give are the constant zero.
pub fn word_bits(le: &[Src]) -> Vec<Src> {
    assert!(le.len() <= 256);
    let mut out = vec![Src::Zero; 256];
    for (k, &bit) in le.iter().enumerate() {
        out[8 * (31 - k / 8) + k % 8] = bit;
    }
    out
}

/// The integer bits of a word's message bits, least significant first: [`word_bits`]' inverse.
pub fn le_bits(word: &[Src]) -> Vec<Src> {
    assert_eq!(word.len(), 256);
    (0..256).map(|k| word[8 * (31 - k / 8) + k % 8]).collect()
}

/// A circuit being built, the values of its free bits, and what it has to count: its hash calls, its permutations
/// and the wires that must be zero.
pub struct Cs {
    b: Builder,
    inputs: Vec<bool>,
    hashes: usize,
    permutations: usize,
    must_be_zero: Vec<Src>,
}

impl Cs {
    /// A circuit with room for about `permutations` Keccak-f permutations.
    pub fn new(permutations: usize) -> Self {
        Self {
            b: Builder::with_capacity(116_000 * permutations + (1 << 16)),
            inputs: Vec::new(),
            hashes: 0,
            permutations: 0,
            must_be_zero: Vec::new(),
        }
    }

    /// A free bit holding `value`.
    pub fn bit(&mut self, value: bool) -> Src {
        self.inputs.push(value);
        self.b.input()
    }

    /// Free bits holding `bytes`, in message order.
    pub fn bytes(&mut self, bytes: &[u8]) -> Vec<Src> {
        (0..8 * bytes.len()).map(|i| self.bit((bytes[i / 8] >> (i % 8)) & 1 == 1)).collect()
    }

    /// `width` free bits holding the low `width` bits of `value`, least significant first: an integer below
    /// `2^width`, whatever `value` is.
    pub fn uint(&mut self, value: u128, width: usize) -> Vec<Src> {
        (0..width).map(|k| self.bit(k < 128 && (value >> k) & 1 == 1)).collect()
    }

    pub fn not(&mut self, x: Src) -> Src {
        self.b.not(x)
    }

    pub fn xor(&mut self, x: Src, y: Src) -> Src {
        self.b.xor(x, y)
    }

    /// `x ∨ y`: the gate's `x ⊕ (¬x ∧ y)`.
    pub fn or(&mut self, x: Src, y: Src) -> Src {
        self.b.chi(x, x, y)
    }

    /// `x ∧ y`: the gate's `0 ⊕ (¬¬x ∧ y)`.
    pub fn and(&mut self, x: Src, y: Src) -> Src {
        let not_x = self.b.not(x);
        self.b.chi(Src::Zero, not_x, y)
    }

    /// The OR of `bits`.
    pub fn any(&mut self, bits: &[Src]) -> Src {
        bits.iter().fold(Src::Zero, |acc, &bit| self.or(acc, bit))
    }

    /// `choose ? yes : no`, bit by bit: `no ⊕ (choose ∧ (yes ⊕ no))`.
    pub fn select(&mut self, choose: Src, yes: &[Src], no: &[Src]) -> Vec<Src> {
        let keep = self.b.not(choose);
        yes.iter()
            .zip(no)
            .map(|(&y, &n)| {
                let differ = self.b.xor(y, n);
                self.b.chi(n, keep, differ)
            })
            .collect()
    }

    /// Keccak-256 of a message of whole bytes, any length, with Ethereum's padding. One call of the original's hash.
    pub fn keccak(&mut self, message: &[Src]) -> Vec<Src> {
        assert_eq!(message.len() % 8, 0);
        let len = message.len() / 8;
        let padded = permutations_of(len) * RATE;
        let mut bits = message.to_vec();
        bits.resize(8 * padded, Src::Zero);
        // 0x01 after the message, 0x80 in the last byte of the block (0x81 when they are the same byte).
        bits[8 * len] = Src::One;
        bits[8 * padded - 1] = Src::One;
        let mut state = [[Src::Zero; 64]; STATE_LANES];
        for block in bits.chunks(8 * RATE) {
            for (i, &bit) in block.iter().enumerate() {
                let lane = state[i / 64][i % 64];
                state[i / 64][i % 64] = self.b.xor(lane, bit);
            }
            state = self.b.keccak_f(state);
            self.permutations += 1;
        }
        self.hashes += 1;
        (0..256).map(|i| state[i / 64][i % 64]).collect()
    }

    /// `(left, right)` of a tree node's two children: `(sibling, node)` when `node_is_right`, else `(node, sibling)`.
    pub fn order(&mut self, node: &[Src], sibling: &[Src], node_is_right: Src) -> (Vec<Src>, Vec<Src>) {
        let keep = self.b.not(node_is_right);
        let (mut left, mut right) = (Vec::with_capacity(256), Vec::with_capacity(256));
        for i in 0..256 {
            let differ = self.b.xor(node[i], sibling[i]);
            let l = self.b.chi(node[i], keep, differ);
            right.push(self.b.xor(l, differ));
            left.push(l);
        }
        (left, right)
    }

    /// One level of a binary Merkle path: `H(left | right)`.
    pub fn merkle_level(&mut self, node: &[Src], sibling: &[Src], node_is_right: Src) -> Vec<Src> {
        let (left, right) = self.order(node, sibling, node_is_right);
        self.keccak(&[left, right].concat())
    }

    /// `x + y` over the integers, least significant bit first, one bit wider than the wider of the two: no wrap.
    pub fn add(&mut self, x: &[Src], y: &[Src]) -> Vec<Src> {
        let n = x.len().max(y.len());
        let get = |v: &[Src], i: usize| v.get(i).copied().unwrap_or(Src::Zero);
        let mut carry = Src::Zero;
        let mut out = Vec::with_capacity(n + 1);
        for i in 0..n {
            let (p, q) = (get(x, i), get(y, i));
            let t = self.b.xor(p, q);
            out.push(self.b.xor(t, carry));
            // The majority of p, q and the carry: q ⊕ (t ∧ (q ⊕ carry)).
            let u = self.b.xor(q, carry);
            let not_t = self.b.not(t);
            carry = self.b.chi(q, not_t, u);
        }
        out.push(carry);
        out
    }

    /// Whether the integer `bits` (least significant first) is above the constant `max`.
    pub fn above(&mut self, bits: &[Src], max: u64) -> Src {
        let (mut above, mut equal) = (Src::Zero, Src::One);
        for k in (0..bits.len()).rev() {
            if (max >> k) & 1 == 0 {
                let here = self.and(equal, bits[k]);
                above = self.or(above, here);
                let clear = self.b.not(bits[k]);
                equal = self.and(equal, clear);
            } else {
                equal = self.and(equal, bits[k]);
            }
        }
        above
    }

    /// A check: `wire` must be zero ([`Cs::flag`]).
    pub fn require_zero(&mut self, wire: Src) {
        if wire != Src::Zero {
            self.must_be_zero.push(wire);
        }
    }

    /// A check: the two bit vectors are equal, the shorter one extended by zeros.
    pub fn require_equal(&mut self, x: &[Src], y: &[Src]) {
        let get = |v: &[Src], i: usize| v.get(i).copied().unwrap_or(Src::Zero);
        for i in 0..x.len().max(y.len()) {
            let differ = self.b.xor(get(x, i), get(y, i));
            self.require_zero(differ);
        }
    }

    /// The checks made so far.
    pub fn checks(&self) -> usize {
        self.must_be_zero.len()
    }

    /// The byte that ends `y`'s preimage: its low bit is the OR of every wire required zero, its other bits zero.
    /// The contract hashes it as `0x00`, so a failed check moves `y`.
    pub fn flag_byte(&mut self) -> Vec<Src> {
        let wires = std::mem::take(&mut self.must_be_zero);
        let flag = self.any(&wires);
        let mut byte = vec![Src::Zero; 8];
        byte[0] = flag;
        byte
    }

    /// Close the gates: the circuit's two public values are the wires `y` and `root`.
    pub fn finish(self, y: Vec<Src>, root: Vec<Src>) -> Built {
        assert!(self.must_be_zero.is_empty(), "a check made after the flag byte");
        assert!(y.len() == 256 && root.len() == 256);
        Built { builder: self.b, inputs: self.inputs, y, root, hashes: self.hashes, permutations: self.permutations }
    }
}

/// A circuit's gates before its last rows are added, and its free bits' values.
pub struct Built {
    pub builder: Builder,
    /// The free bits' values, in the order [`Circuit::cells`] takes them.
    pub inputs: Vec<bool>,
    pub y: Vec<Src>,
    pub root: Vec<Src>,
    /// The Keccak-256 calls.
    pub hashes: usize,
    /// The Keccak-f permutations those calls take.
    pub permutations: usize,
}

impl Built {
    /// The rows the circuit uses: its gates (the eleven anchor rows included), the 504 rows that pack the public
    /// words and the 16 random rows.
    pub fn rows(&self) -> usize {
        self.builder.len() + PUBLIC_WORDS * (WORD_BITS - 1) + RANDOM_ROWS
    }

    /// The table that holds those rows has `2^log_rows` rows.
    pub fn log_rows(&self) -> usize {
        (self.rows().next_power_of_two().ilog2() as usize).max(MIN_LOG_ROWS)
    }

    /// The finished circuit, at the fewest rows that hold it, and its free bits' values.
    pub fn circuit(self) -> (Circuit, Vec<bool>) {
        let log_rows = self.log_rows();
        (self.builder.finish(log_rows, &public_words(&self.y, &self.root)), self.inputs)
    }

    /// The two public values the circuit computes from its free bits. Panics unless the witness fills the circuit
    /// (every gate and every wire holds) and the pinned cells hold those two values: what the verifier would pin.
    pub fn evaluate(self) -> Statement {
        let (y, root) = (self.y.clone(), self.root.clone());
        let (circuit, inputs) = self.circuit();
        let bits = circuit.outputs(&inputs);
        let bytes = |wires: &[Src]| -> Word {
            std::array::from_fn(|j| (0..8).fold(0u8, |acc, k| acc | (read(&bits, wires[8 * j + k]) << k)))
        };
        let statement = Statement { y: bytes(&y), root: bytes(&root) };
        let cells = circuit.cells(&inputs);
        assert_eq!(circuit.check_k(&cells), Ok(()));
        assert!(circuit.errors_have_their_own_poles());
        let pinned = anchor_values(&statement.words());
        assert!((0..pinned.len()).all(|k| cells[anchor_cell(k)] == pinned[k]));
        statement
    }
}

/// A path of `depth` levels with made-up siblings: no tree is built. For measurements at depths whose trees do not
/// fit in memory; the root is whatever the path folds to.
pub fn made_up_siblings(depth: usize, mut next: impl FnMut() -> u64) -> Vec<Word> {
    (0..depth).map(|_| std::array::from_fn(|_| next() as u8)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::test_rng::Rng;

    fn circuit_hash(bytes: &[u8]) -> (Word, usize) {
        let mut cs = Cs::new(permutations_of(bytes.len()));
        let message = cs.bytes(bytes);
        let digest = cs.keccak(&message);
        let built = cs.finish(digest, vec![Src::Zero; 256]);
        let permutations = built.permutations;
        (built.evaluate().y, permutations)
    }

    /// The circuit's Keccak-256 is Ethereum's at every length the three circuits hash, and at the lengths around a
    /// block's end.
    #[test]
    fn keccak_matches_at_every_length_used() {
        let mut rng = Rng::new(0x9001);
        for len in [0, 31, 32, 62, 64, 96, 135, 136, 137, 161, 192, 193, 225, 257, 271, 272] {
            let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
            let (digest, permutations) = circuit_hash(&bytes);
            assert_eq!(digest, keccak256(&bytes), "{len} bytes");
            assert_eq!(digest.to_vec(), {
                use sha3::Digest;
                sha3::Keccak256::digest(&bytes).to_vec()
            });
            assert_eq!(permutations, permutations_of(len));
        }
    }

    /// The adder does not wrap, the comparison with a constant is exact, and a word's integer is big-endian.
    #[test]
    fn integers() {
        let mut rng = Rng::new(0x9002);
        for _ in 0..8 {
            let (x, y) = (rng.next_u64() as u128, (rng.next_u64() as u128) << 60);
            let max = rng.next_u64() % 64;
            let depth = rng.next_u64() % 64;
            let mut cs = Cs::new(1);
            let (xb, yb) = (cs.uint(x, 64), cs.uint(y, 124));
            let sum = cs.add(&xb, &yb);
            assert_eq!(sum.len(), 125);
            let d = cs.uint(depth as u128, 6);
            let above = cs.above(&d, max);
            let mut second = vec![Src::Zero; 256];
            second[0] = above;
            let built = cs.finish(word_bits(&sum), second);
            let got = built.evaluate();
            assert_eq!(got.y, word_of(x + y));
            assert_eq!(got.root[0], (depth > max) as u8, "{depth} > {max}");
        }
    }
}
