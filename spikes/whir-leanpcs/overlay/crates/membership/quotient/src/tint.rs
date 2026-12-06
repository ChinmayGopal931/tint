// Tint spike (not part of leanPCS): Tint's join-split spend statement, with Keccak-256 in place of Poseidon2,
// written on leanPCS's one-gate binary circuit builder (`crate::circuit::Builder`). Research code, not audited.
//! A Tint spend as a χ-gate circuit.
//!
//! Hashes are Ethereum's `keccak256`, `H`. For one asset `asset` (20 bytes):
//!
//! - `npk = H(nk)`
//! - `policyHash = H(policyAddress[20] | policyWitness[32])`
//! - `commitment = H(asset[20] | amount[16, big-endian] | policyHash[32] | npk[32] | random[32])` (132 bytes, one
//!   Keccak-f permutation; Tint today hashes `poseidon2(asset, amount, poseidon2(policyHash, npk, random))`)
//! - `nullifier = H(nk | commitment)`
//! - membership: a binary Merkle path of `depth` levels from `commitment` (the leaf) to `root`,
//!   `H(left | right)` a level, every input against the same `root`
//! - value: `Σ input amounts = Σ output amounts + Σ withdrawal amounts`, over the integers (no wrap)
//!
//! The statement is leanPCS's two public 32-byte values, `(y, root)`. `y` is a digest of every other public signal,
//! which the contract recomputes from its calldata:
//!
//!   `y = H(for each input: nullifier[32] | policyAddress[20]; for each output: commitment[32];
//!          for each withdrawal: amount[16]; asset[20] if any withdrawal; bind[32]; flags[1])`
//!
//! `bind` is whatever the contract wants the proof bound to (Tint's `boundParamsHash`/`operationHash`, withdrawal
//! recipients): the circuit takes it as free bits and only hashes it. `flags` is one byte the contract hashes as
//! zero; its low bit is the OR of every "must be zero" wire of the circuit (unequal roots, unbalanced values,
//! overflow), which is how this builder (it has no assert-equal) enforces equalities.

use primitives::hash::{STATE_LANES, hash as keccak256};

use crate::circuit::{Builder, Circuit, LOG_ROWS, Src, public_words};
use crate::statement::Statement;

/// Keccak-256's rate in bytes.
const RATE: usize = 136;

/// The circuit's size: inputs × outputs × withdrawals, and the Merkle depth.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub inputs: usize,
    pub outputs: usize,
    pub withdrawals: usize,
    pub depth: usize,
}

#[derive(Clone, Debug)]
pub struct InputNote {
    pub nk: [u8; 32],
    pub policy_address: [u8; 20],
    pub policy_witness: [u8; 32],
    pub amount: u128,
    pub random: [u8; 32],
    pub siblings: Vec<[u8; 32]>,
    /// Bit `i`: the sibling is on the left at level `i`.
    pub directions: u64,
}

#[derive(Clone, Debug)]
pub struct OutputNote {
    pub npk: [u8; 32],
    pub policy_hash: [u8; 32],
    pub amount: u128,
    pub random: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Spend {
    pub asset: [u8; 20],
    pub bind: [u8; 32],
    pub inputs: Vec<InputNote>,
    pub outputs: Vec<OutputNote>,
    pub withdrawals: Vec<u128>,
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    keccak256(&parts.concat())
}

pub fn commitment(asset: &[u8; 20], amount: u128, policy_hash: &[u8; 32], npk: &[u8; 32], random: &[u8; 32]) -> [u8; 32] {
    h(&[asset, &amount.to_be_bytes(), policy_hash, npk, random])
}

impl InputNote {
    pub fn npk(&self) -> [u8; 32] {
        h(&[&self.nk])
    }
    pub fn policy_hash(&self) -> [u8; 32] {
        h(&[&self.policy_address, &self.policy_witness])
    }
    pub fn commitment(&self, asset: &[u8; 20]) -> [u8; 32] {
        commitment(asset, self.amount, &self.policy_hash(), &self.npk(), &self.random)
    }
    pub fn nullifier(&self, asset: &[u8; 20]) -> [u8; 32] {
        h(&[&self.nk, &self.commitment(asset)])
    }
    pub fn root(&self, asset: &[u8; 20]) -> [u8; 32] {
        self.siblings.iter().enumerate().fold(self.commitment(asset), |node, (i, s)| {
            if (self.directions >> i) & 1 == 1 { h(&[s, &node]) } else { h(&[&node, s]) }
        })
    }
}

impl Spend {
    /// What the contract hashes into `y`: the public signals (flags zero).
    pub fn digest_preimage(&self) -> Vec<u8> {
        let mut m = Vec::new();
        for i in &self.inputs {
            m.extend(i.nullifier(&self.asset));
            m.extend(i.policy_address);
        }
        for o in &self.outputs {
            m.extend(commitment(&self.asset, o.amount, &o.policy_hash, &o.npk, &o.random));
        }
        for w in &self.withdrawals {
            m.extend(w.to_be_bytes());
        }
        if !self.withdrawals.is_empty() {
            m.extend(self.asset);
        }
        m.extend(self.bind);
        m.push(0);
        m
    }

    pub fn statement(&self) -> Statement {
        Statement { y: keccak256(&self.digest_preimage()), root: self.inputs[0].root(&self.asset) }
    }

    pub fn shape(&self) -> Shape {
        Shape {
            inputs: self.inputs.len(),
            outputs: self.outputs.len(),
            withdrawals: self.withdrawals.len(),
            depth: self.inputs[0].siblings.len(),
        }
    }
}

/// A random balanced spend of `shape` whose inputs all lie in one Merkle tree: the inputs are leaves `0..n` of a
/// tree whose other leaves are random (built natively).
pub fn random_spend(shape: Shape, mut next: impl FnMut() -> u64) -> Spend {
    let mut bytes32 = || -> [u8; 32] { std::array::from_fn(|_| next() as u8) };
    let asset: [u8; 20] = bytes32()[..20].try_into().unwrap();
    let bind = bytes32();
    // Amounts below 2^100 so sums never overflow.
    let mut inputs: Vec<InputNote> = (0..shape.inputs)
        .map(|k| {
            let s = bytes32();
            InputNote {
                nk: bytes32(),
                policy_address: s[..20].try_into().unwrap(),
                policy_witness: bytes32(),
                amount: (u128::from_be_bytes(bytes32()[..16].try_into().unwrap()) >> 28) + k as u128,
                random: bytes32(),
                siblings: vec![],
                directions: 0,
            }
        })
        .collect();
    let total: u128 = inputs.iter().map(|i| i.amount).sum();
    let parts = shape.outputs + shape.withdrawals;
    let each = total / parts as u128;
    let mut amounts = vec![each; parts];
    amounts[0] += total - each * parts as u128;
    let outputs = (0..shape.outputs)
        .map(|k| OutputNote { npk: bytes32(), policy_hash: bytes32(), amount: amounts[k], random: bytes32() })
        .collect();
    let withdrawals = amounts[shape.outputs..].to_vec();

    // The tree: level 0 holds the inputs' commitments at leaves 0..n, then random leaves; only the nodes the paths
    // need are built (the subtree over leaves 0..2^k is explicit, everything to its right is a random node).
    let leaves: Vec<[u8; 32]> = inputs.iter().map(|i| i.commitment(&asset)).collect();
    let width = leaves.len().next_power_of_two();
    let mut level: Vec<[u8; 32]> = leaves.clone();
    level.resize(width, [0; 32]);
    for slot in level.iter_mut().skip(leaves.len()) {
        *slot = bytes32();
    }
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        level = level.chunks(2).map(|p| h(&[&p[0], &p[1]])).collect();
        levels.push(level.clone());
    }
    let low = levels.len() - 1; // levels inside the explicit subtree
    let upper: Vec<[u8; 32]> = (low..shape.depth).map(|_| bytes32()).collect();
    for (k, input) in inputs.iter_mut().enumerate() {
        let mut siblings = Vec::new();
        let mut directions = 0u64;
        for l in 0..low {
            let at = k >> l;
            siblings.push(levels[l][at ^ 1]);
            directions |= ((at & 1) as u64) << l;
        }
        siblings.extend(&upper); // the explicit subtree is the leftmost: always a left child above it
        input.siblings = siblings;
        input.directions = directions;
    }
    Spend { asset, bind, inputs, outputs, withdrawals }
}

/// Allocates free bits and, when given a witness, records their values in allocation order.
struct Alloc<'a> {
    b: &'a mut Builder,
    bits: Vec<bool>,
}

impl Alloc<'_> {
    fn bits_of(&mut self, bytes: &[u8]) -> Vec<Src> {
        (0..8 * bytes.len())
            .map(|i| {
                self.bits.push((bytes[i / 8] >> (i % 8)) & 1 == 1);
                self.b.input()
            })
            .collect()
    }
    fn bit(&mut self, v: bool) -> Src {
        self.bits.push(v);
        self.b.input()
    }
}

fn or(b: &mut Builder, x: Src, y: Src) -> Src {
    // χ(x, x, y) = x ⊕ (¬x ∧ y) = x ∨ y.
    b.chi(x, x, y)
}

/// Keccak-256 of a message of bits (byte-major, low bit first), any length, Ethereum padding.
fn keccak256_bits(b: &mut Builder, message: &[Src]) -> Vec<Src> {
    assert_eq!(message.len() % 8, 0);
    let len = message.len() / 8;
    let padded = (len / RATE + 1) * RATE;
    let mut bits = message.to_vec();
    bits.resize(8 * padded, Src::Zero);
    // 0x01 after the message, 0x80 in the block's last byte (0x81 when they coincide).
    bits[8 * len] = Src::One;
    bits[8 * padded - 1] = Src::One;
    let mut state = [[Src::Zero; 64]; STATE_LANES];
    for block in bits.chunks(8 * RATE) {
        for (i, &bit) in block.iter().enumerate() {
            let s = state[i / 64][i % 64];
            state[i / 64][i % 64] = b.xor(s, bit);
        }
        state = b.keccak_f(state);
    }
    (0..256).map(|i| state[i / 64][i % 64]).collect()
}

/// `a + b`, little-endian bit vectors, one bit wider than the wider.
fn add(b: &mut Builder, x: &[Src], y: &[Src]) -> Vec<Src> {
    let n = x.len().max(y.len());
    let get = |v: &[Src], i: usize| v.get(i).copied().unwrap_or(Src::Zero);
    let mut carry = Src::Zero;
    let mut out = Vec::with_capacity(n + 1);
    for i in 0..n {
        let (p, q) = (get(x, i), get(y, i));
        let t = b.xor(p, q);
        out.push(b.xor(t, carry));
        // maj(p, q, c) = q ⊕ (t ∧ (q ⊕ c)) = χ(q, ¬t, q ⊕ c).
        let u = b.xor(q, carry);
        let nt = b.not(t);
        carry = b.chi(q, nt, u);
    }
    out.push(carry);
    out
}

/// The 128 bits of a 16-byte big-endian amount laid out as message bits, little-endian by value.
fn amount_le(bytes_bits: &[Src]) -> Vec<Src> {
    (0..128).map(|k| bytes_bits[8 * (15 - k / 8) + k % 8]).collect()
}

/// The circuit of `shape`, and its free inputs for `spend` (zeros when `None`; the structure never depends on it).
/// Returns the builder before `finish`, so a too-large shape can still be counted.
pub fn build(shape: Shape, spend: Option<&Spend>) -> (Builder, Vec<bool>, Vec<Src>, Vec<Src>) {
    let dummy;
    let spend = match spend {
        Some(s) => s,
        None => {
            let mut z = 0u64;
            dummy = random_spend(shape, || {
                z = z.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                z >> 33
            });
            &dummy
        }
    };
    assert_eq!(spend.inputs.len(), shape.inputs);
    assert_eq!(spend.outputs.len(), shape.outputs);
    assert_eq!(spend.withdrawals.len(), shape.withdrawals);
    let mut builder = Builder::with_capacity(1 << LOG_ROWS);
    let mut a = Alloc { b: &mut builder, bits: Vec::new() };
    let asset = a.bits_of(&spend.asset);
    let bind = a.bits_of(&spend.bind);
    let mut must_be_zero: Vec<Src> = Vec::new();
    let mut digest_msg: Vec<Src> = Vec::new();
    let mut root: Option<Vec<Src>> = None;
    let mut sum_in: Vec<Src> = vec![];

    for note in &spend.inputs {
        let nk = a.bits_of(&note.nk);
        let paddr = a.bits_of(&note.policy_address);
        let pwit = a.bits_of(&note.policy_witness);
        let amount = a.bits_of(&note.amount.to_be_bytes());
        let random = a.bits_of(&note.random);
        let npk = keccak256_bits(a.b, &nk);
        let policy_hash = keccak256_bits(a.b, &[&paddr[..], &pwit].concat());
        let cm = keccak256_bits(a.b, &[&asset[..], &amount, &policy_hash, &npk, &random].concat());
        let nf = keccak256_bits(a.b, &[&nk[..], &cm].concat());
        // Membership.
        let mut node = cm;
        for level in 0..shape.depth {
            let sibling = a.bits_of(&note.siblings[level]);
            let direction = a.bit((note.directions >> level) & 1 == 1);
            let b = &mut *a.b;
            let keep = b.not(direction);
            let (mut left, mut right) = (Vec::with_capacity(256), Vec::with_capacity(256));
            for i in 0..256 {
                let differ = b.xor(node[i], sibling[i]);
                let l = b.chi(node[i], keep, differ);
                right.push(b.xor(l, differ));
                left.push(l);
            }
            node = keccak256_bits(b, &[left, right].concat());
        }
        match &root {
            None => root = Some(node),
            Some(r) => {
                for i in 0..256 {
                    let d = a.b.xor(r[i], node[i]);
                    must_be_zero.push(d);
                }
            }
        }
        sum_in = add(a.b, &sum_in, &amount_le(&amount));
        digest_msg.extend(nf);
        digest_msg.extend(paddr);
    }
    let mut sum_out: Vec<Src> = vec![];
    for note in &spend.outputs {
        let npk = a.bits_of(&note.npk);
        let ph = a.bits_of(&note.policy_hash);
        let amount = a.bits_of(&note.amount.to_be_bytes());
        let random = a.bits_of(&note.random);
        let cm = keccak256_bits(a.b, &[&asset[..], &amount, &ph, &npk, &random].concat());
        sum_out = add(a.b, &sum_out, &amount_le(&amount));
        digest_msg.extend(cm);
    }
    for w in &spend.withdrawals {
        let amount = a.bits_of(&w.to_be_bytes());
        sum_out = add(a.b, &sum_out, &amount_le(&amount));
        digest_msg.extend(amount);
    }
    if !spend.withdrawals.is_empty() {
        digest_msg.extend(asset.iter().copied());
    }
    // Balance: equal as integers (both sums are exact, one bit wider each addition).
    let width = sum_in.len().max(sum_out.len());
    for i in 0..width {
        let x = sum_in.get(i).copied().unwrap_or(Src::Zero);
        let y = sum_out.get(i).copied().unwrap_or(Src::Zero);
        let d = a.b.xor(x, y);
        must_be_zero.push(d);
    }
    let flag = must_be_zero.into_iter().fold(Src::Zero, |acc, bit| or(a.b, acc, bit));
    digest_msg.extend(bind);
    digest_msg.push(flag);
    digest_msg.extend([Src::Zero; 7]);
    let y = keccak256_bits(a.b, &digest_msg);
    let bits = a.bits;
    (builder, bits, y, root.expect("an input"))
}

/// Rows the gates of `shape` use before the public packing rows, and the Keccak-f permutations it computes.
pub fn rows(shape: Shape) -> usize {
    build(shape, None).0.len()
}

pub fn permutations(shape: Shape) -> usize {
    let digest_bytes = 52 * shape.inputs
        + 32 * shape.outputs
        + 16 * shape.withdrawals
        + if shape.withdrawals > 0 { 20 } else { 0 }
        + 33;
    shape.inputs * (4 + shape.depth) + shape.outputs + digest_bytes / RATE + 1
}

/// The finished circuit of `shape` (panics past `2^LOG_ROWS` rows).
pub fn circuit(shape: Shape) -> Circuit {
    let (b, _, y, root) = build(shape, None);
    b.finish(LOG_ROWS, &public_words(&y, &root))
}

/// The free inputs of [`circuit`]`(spend.shape())` for `spend`.
pub fn inputs(spend: &Spend) -> Vec<bool> {
    build(spend.shape(), Some(spend)).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{anchor_cell, anchor_values};
    use primitives::test_rng::Rng;

    fn spend(shape: Shape) -> Spend {
        let mut rng = Rng::new(0x71A7);
        random_spend(shape, || rng.next_u64())
    }

    /// A small shape: the circuit computes the native statement, and an unbalanced spend raises the flag.
    #[test]
    fn small_spend_matches_native() {
        let shape = Shape { inputs: 2, outputs: 1, withdrawals: 1, depth: 1 };
        let s = spend(shape);
        let (b, bits, y, root) = build(shape, Some(&s));
        let c = b.finish(21, &public_words(&y, &root));
        let cells = c.cells(&bits);
        assert_eq!(c.check_k(&cells), Ok(()));
        assert!(c.errors_have_their_own_poles());
        let st = s.statement();
        for (k, &v) in anchor_values(&st.words()).iter().enumerate() {
            assert_eq!(cells[anchor_cell(k)], v, "anchor {k}");
        }
        // Unbalanced: the digest moves (the flag bit is set), so the statement differs.
        let mut bad = s.clone();
        bad.withdrawals[0] += 1;
        let (b2, bits2, y2, root2) = build(shape, Some(&bad));
        let c2 = b2.finish(21, &public_words(&y2, &root2));
        let cells2 = c2.cells(&bits2);
        let words = anchor_values(&bad.statement().words());
        assert!((0..4).any(|k| cells2[anchor_cell(k)] != words[k]), "flag must move y");
    }

    #[test]
    fn row_counts() {
        for shape in [
            Shape { inputs: 1, outputs: 1, withdrawals: 0, depth: 32 },
            Shape { inputs: 1, outputs: 1, withdrawals: 0, depth: 30 },
            Shape { inputs: 1, outputs: 1, withdrawals: 1, depth: 32 },
            Shape { inputs: 1, outputs: 1, withdrawals: 1, depth: 29 },
            Shape { inputs: 5, outputs: 5, withdrawals: 2, depth: 32 },
        ] {
            println!("{shape:?}: {} rows, {} permutations", rows(shape), permutations(shape));
        }
    }
}
