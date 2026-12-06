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
//! - membership, one of:
//!   - [`Acc::Merkle`]: a binary Merkle path of `depth` levels from `commitment` (the leaf) to `root`, `H(left | right)`
//!     a level, every input against the same `root`;
//!   - [`Acc::SkewMmr`]: Tint's accumulator, `skew-mmr` at `828dacc` (the hashed-leaf variant), with
//!     `SkewMmrWithHistory`'s default `_hash`, `keccak256(abi.encode(element, left, right))`. The note's node is
//!     `H(commitment | c0 | c1)` (`c0 = c1 = 0` for a leaf); up to `depth` steps then fold it into its tree's root as
//!     `H(element | sibling | node)` or `H(element | node | sibling)`; that root must be one of the frontier's `depth`
//!     roots (zero-padded). The statement's `root` is `H(roots[0] | .. | roots[depth - 1])`, which the contract
//!     recomputes from the roots it already checks against its history.
//! - value: `Σ input amounts = Σ output amounts + Σ withdrawal amounts`, over the integers (no wrap)
//!
//! [`Part::Full`] proves all of it in one proof. A spend too large for one proof splits into one [`Part::Input`] proof
//! per input and one [`Part::Balance`] proof, linked by `link = H(asset[20] | amount[16] | blind[32])`: each input
//! proof computes its note's link, and the balance proof opens every link and checks the sum. A link hides its amount
//! (`blind` is fresh randomness) and binds it (a Keccak preimage), and every proof hashes the same `bind`.
//!
//! The statement is leanPCS's two public 32-byte values, `(y, root)`. `y` is a digest of every other public signal,
//! which the contract recomputes from its calldata ([`Spend::digest_preimage`]):
//!
//! - Full: `y = H(for each input: nullifier[32] | policyAddress[20]; for each output: commitment[32];
//!   for each withdrawal: amount[16]; asset[20] if any withdrawal; bind[32]; flags[1])`
//! - Input: `y = H(nullifier[32] | policyAddress[20] | link[32] | bind[32] | flags[1])`
//! - Balance: `y = H(for each input: link[32]; for each output: commitment[32]; for each withdrawal: amount[16];
//!   asset[20] if any withdrawal; bind[32]; flags[1])`, with `root = 0`
//!
//! `bind` is whatever the contract wants the proof bound to (Tint's `boundParamsHash`/`operationHash`, withdrawal
//! recipients): the circuit takes it as free bits and only hashes it. `flags` is one byte the contract hashes as
//! zero; its low bit is the OR of every "must be zero" wire of the circuit (unequal roots, a path that misses the
//! frontier, unbalanced values), which is how this builder (it has no assert-equal) enforces equalities.

use primitives::hash::{STATE_LANES, hash as keccak256};
use skew_mmr::SkewMmr;
use skew_mmr::hasher::Hasher;

use crate::circuit::{Builder, Circuit, Src, public_words};
use crate::protocol::{MAX_LOG_ROWS, MIN_LOG_ROWS};
use crate::statement::Statement;

/// Keccak-256's rate in bytes.
const RATE: usize = 136;

/// Tint's skew-MMR capacity, `MMR_MAX_DEPTH` (`Constants.sol`): the frontier has one root per possible tree.
pub const MMR_MAX_DEPTH: usize = 42;

/// Rows [`Builder::finish`] adds after the gates (63 packing rows per public word and the random rows), with room to
/// spare.
const FINISH_ROWS: usize = 1024;

/// How an input proves its note exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acc {
    /// A binary Keccak Merkle tree of `depth` levels (the first spike's stand-in).
    Merkle,
    /// Tint's skew-MMR, with a frontier of `depth` roots and paths of up to `depth` steps.
    SkewMmr,
}

/// Which statement a proof shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The whole spend.
    Full,
    /// One input of a split spend: the note, its membership, its nullifier and its link.
    Input,
    /// The rest of a split spend: every input's link opened, the outputs, the withdrawals and the balance.
    Balance,
}

/// The circuit's size: inputs × outputs × withdrawals, and the accumulator's depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub inputs: usize,
    pub outputs: usize,
    pub withdrawals: usize,
    pub depth: usize,
    pub acc: Acc,
}

impl Shape {
    /// `inputs,outputs,withdrawals,depth` for a Merkle tree of that depth, or `inputs,outputs,withdrawals,mmr` for
    /// Tint's skew-MMR ([`MMR_MAX_DEPTH`]).
    pub fn parse(s: &str) -> Shape {
        let v: Vec<&str> = s.split(',').map(str::trim).collect();
        assert_eq!(v.len(), 4, "TINT_SHAPE is inputs,outputs,withdrawals,depth (or mmr)");
        let n = |x: &str| x.parse::<usize>().expect("TINT_SHAPE");
        let (depth, acc) = if v[3] == "mmr" { (MMR_MAX_DEPTH, Acc::SkewMmr) } else { (n(v[3]), Acc::Merkle) };
        Shape { inputs: n(v[0]), outputs: n(v[1]), withdrawals: n(v[2]), depth, acc }
    }

    /// [`Shape::parse`] of `TINT_SHAPE`, `1,1,0,30` by default.
    pub fn from_env() -> Shape {
        Shape::parse(&std::env::var("TINT_SHAPE").unwrap_or_else(|_| "1,1,0,30".into()))
    }

    /// The shape of one input's proof, when the spend is split.
    pub fn input_part(self) -> Shape {
        Shape { inputs: 1, outputs: 0, withdrawals: 0, ..self }
    }

    /// The shape of the balance proof, when the spend is split.
    pub fn balance_part(self) -> Shape {
        Shape { depth: 0, ..self }
    }
}

/// One step of a skew-MMR path (`skew_mmr::proof::Step`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MmrStep {
    pub element: [u8; 32],
    pub sibling: [u8; 32],
    /// The node is the right child: the step hashes `H(element | sibling | node)`.
    pub right: bool,
}

/// A note's place in the skew-MMR (`skew_mmr::proof::Proof` without the roots, which the spend holds once).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MmrPath {
    /// The children of the note's own node, zero for a leaf.
    pub children: ([u8; 32], [u8; 32]),
    pub steps: Vec<MmrStep>,
    /// The frontier root the path ends at.
    pub tree: usize,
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
    /// The note's skew-MMR path ([`Acc::SkewMmr`]).
    pub mmr: MmrPath,
    /// The randomness of the note's link, for a split spend.
    pub blind: [u8; 32],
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
    pub acc: Acc,
    /// The skew-MMR frontier, `depth` roots, zero-padded ([`Acc::SkewMmr`]; empty for [`Acc::Merkle`]).
    pub roots: Vec<[u8; 32]>,
    /// Every element appended to the skew-MMR, in order, so a contract can rebuild the same accumulator.
    pub appended: Vec<[u8; 32]>,
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    keccak256(&parts.concat())
}

/// `SkewMmrWithHistory._hash`'s default: `keccak256(abi.encode(element, left, right))`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keccak;

impl Hasher<[u8; 32]> for Keccak {
    fn hash(element: &[u8; 32], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        h(&[element, left, right])
    }
}

/// Tint's accumulator over Keccak, as `skew-mmr` builds it.
pub type Mmr = SkewMmr<MMR_MAX_DEPTH, [u8; 32], Keccak>;

pub fn commitment(asset: &[u8; 20], amount: u128, policy_hash: &[u8; 32], npk: &[u8; 32], random: &[u8; 32]) -> [u8; 32] {
    h(&[asset, &amount.to_be_bytes(), policy_hash, npk, random])
}

/// What links a split spend's input proof to its balance proof.
pub fn link(asset: &[u8; 20], amount: u128, blind: &[u8; 32]) -> [u8; 32] {
    h(&[asset, &amount.to_be_bytes(), blind])
}

/// The statement's `root` for a skew-MMR spend: the frontier's roots, hashed in order.
pub fn frontier_hash(roots: &[[u8; 32]]) -> [u8; 32] {
    keccak256(&roots.concat())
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
    pub fn link(&self, asset: &[u8; 20]) -> [u8; 32] {
        link(asset, self.amount, &self.blind)
    }
    /// The Merkle root of the note's path.
    pub fn root(&self, asset: &[u8; 20]) -> [u8; 32] {
        self.siblings.iter().enumerate().fold(self.commitment(asset), |node, (i, s)| {
            if (self.directions >> i) & 1 == 1 { h(&[s, &node]) } else { h(&[&node, s]) }
        })
    }
    /// The root of the note's skew-MMR tree (`skew_mmr::proof::Proof::verify`'s fold).
    pub fn peak(&self, asset: &[u8; 20]) -> [u8; 32] {
        let (c0, c1) = &self.mmr.children;
        self.mmr.steps.iter().fold(h(&[&self.commitment(asset), c0, c1]), |node, s| {
            if s.right { h(&[&s.element, &s.sibling, &node]) } else { h(&[&s.element, &node, &s.sibling]) }
        })
    }
}

impl Spend {
    /// What the contract hashes into `y` for `part`: the public signals, flags zero. A [`Part::Input`] spend has
    /// exactly one input ([`Spend::only_input`]).
    pub fn digest_preimage(&self, part: Part) -> Vec<u8> {
        let mut m = Vec::new();
        match part {
            Part::Full => {
                for i in &self.inputs {
                    m.extend(i.nullifier(&self.asset));
                    m.extend(i.policy_address);
                }
            }
            Part::Input => {
                assert_eq!(self.inputs.len(), 1, "an input proof covers one input");
                let i = &self.inputs[0];
                m.extend(i.nullifier(&self.asset));
                m.extend(i.policy_address);
                m.extend(i.link(&self.asset));
            }
            Part::Balance => {
                for i in &self.inputs {
                    m.extend(i.link(&self.asset));
                }
            }
        }
        if part != Part::Input {
            for o in &self.outputs {
                m.extend(commitment(&self.asset, o.amount, &o.policy_hash, &o.npk, &o.random));
            }
            for w in &self.withdrawals {
                m.extend(w.to_be_bytes());
            }
            if !self.withdrawals.is_empty() {
                m.extend(self.asset);
            }
        }
        m.extend(self.bind);
        m.push(0);
        m
    }

    /// The statement of `part`.
    pub fn statement_of(&self, part: Part) -> Statement {
        let root = match (part, self.acc) {
            (Part::Balance, _) => [0; 32],
            (_, Acc::Merkle) => self.inputs[0].root(&self.asset),
            (_, Acc::SkewMmr) => frontier_hash(&self.roots),
        };
        Statement { y: keccak256(&self.digest_preimage(part)), root }
    }

    /// The statement of the whole spend in one proof.
    pub fn statement(&self) -> Statement {
        self.statement_of(Part::Full)
    }

    /// The spend that input `k`'s proof covers: that input alone, no outputs or withdrawals.
    pub fn only_input(&self, k: usize) -> Spend {
        Spend { inputs: vec![self.inputs[k].clone()], outputs: vec![], withdrawals: vec![], ..self.clone() }
    }

    pub fn shape(&self) -> Shape {
        Shape {
            inputs: self.inputs.len(),
            outputs: self.outputs.len(),
            withdrawals: self.withdrawals.len(),
            depth: match self.acc {
                Acc::Merkle => self.inputs[0].siblings.len(),
                Acc::SkewMmr => self.roots.len(),
            },
            acc: self.acc,
        }
    }
}

/// Elements appended to the skew-MMR around the inputs, so their paths are real ones of a used accumulator.
pub const MMR_FILL: usize = 4096;

/// A random balanced spend of `shape`: [`random_spend_with`] and [`MMR_FILL`].
pub fn random_spend(shape: Shape, next: impl FnMut() -> u64) -> Spend {
    random_spend_with(shape, MMR_FILL, next)
}

/// A random balanced spend of `shape`. For [`Acc::Merkle`] the inputs are leaves `0..n` of a tree whose other leaves
/// are random (built natively). For [`Acc::SkewMmr`] they are spread among `fill` random elements of a real
/// `skew-mmr` accumulator, and their paths are its proofs.
pub fn random_spend_with(shape: Shape, fill: usize, mut next: impl FnMut() -> u64) -> Spend {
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
                mmr: MmrPath::default(),
                blind: [0; 32],
            }
        })
        .collect();
    let total: u128 = inputs.iter().map(|i| i.amount).sum();
    let parts = shape.outputs + shape.withdrawals;
    let amounts = if parts == 0 {
        vec![]
    } else {
        let each = total / parts as u128;
        let mut amounts = vec![each; parts];
        amounts[0] += total - each * parts as u128;
        amounts
    };
    let outputs = (0..shape.outputs)
        .map(|k| OutputNote { npk: bytes32(), policy_hash: bytes32(), amount: amounts[k], random: bytes32() })
        .collect();
    let withdrawals = amounts[shape.outputs..].to_vec();
    let mut roots = vec![];
    let mut appended = vec![];

    match shape.acc {
        Acc::Merkle if shape.depth > 0 => {
            // The tree: level 0 holds the inputs' commitments at leaves 0..n, then random leaves; only the nodes the
            // paths need are built (the subtree over leaves 0..2^k is explicit, everything to its right is a random
            // node).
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
        }
        Acc::SkewMmr if shape.depth > 0 => {
            let mut mmr = Mmr::new();
            let n = inputs.len();
            let mut at = Vec::with_capacity(n);
            for k in 0..fill + n {
                // Input `j` goes in after `(j + 1) * fill / (n + 1)` of the random elements.
                let slot = at.len();
                if slot < n && k == (slot + 1) * fill / (n + 1) + slot {
                    at.push(mmr.len());
                    appended.push(inputs[slot].commitment(&asset));
                } else {
                    appended.push(bytes32());
                }
                mmr.append(*appended.last().unwrap());
            }
            let frontier = mmr.roots();
            assert!(frontier[shape.depth..].iter().all(Option::is_none), "the frontier fits {} roots", shape.depth);
            roots = frontier[..shape.depth].iter().map(|r| r.unwrap_or_default()).collect();
            for (input, &index) in inputs.iter_mut().zip(&at) {
                let proof = mmr.prove(index);
                assert!(proof.verify(), "skew-mmr proves its own element");
                assert!(proof.path_len <= shape.depth && proof.tree < shape.depth);
                input.mmr = MmrPath {
                    children: proof.children.unwrap_or_default(),
                    steps: proof.path[..proof.path_len]
                        .iter()
                        .map(|s| {
                            let s = s.clone().expect("a step within the path");
                            MmrStep { element: s.element, sibling: s.sibling, right: s.right }
                        })
                        .collect(),
                    tree: proof.tree,
                };
                assert_eq!(input.peak(&asset), roots[proof.tree], "the native fold agrees with skew-mmr");
            }
        }
        _ => {}
    }
    for input in &mut inputs {
        input.blind = bytes32();
    }
    Spend { asset, bind, inputs, outputs, withdrawals, acc: shape.acc, roots, appended }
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

/// `¬x ∧ y`: χ(0, x, y) = 0 ⊕ (¬x ∧ y).
fn and_not(b: &mut Builder, x: Src, y: Src) -> Src {
    b.chi(Src::Zero, x, y)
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

/// `(left, right)` = `(sibling, node)` when `on_left` (the sibling is on the left), else `(node, sibling)`.
fn order(b: &mut Builder, node: &[Src], sibling: &[Src], on_left: Src) -> (Vec<Src>, Vec<Src>) {
    let keep = b.not(on_left);
    let (mut left, mut right) = (Vec::with_capacity(256), Vec::with_capacity(256));
    for i in 0..256 {
        let differ = b.xor(node[i], sibling[i]);
        let l = b.chi(node[i], keep, differ);
        right.push(b.xor(l, differ));
        left.push(l);
    }
    (left, right)
}

/// The circuit of `shape` and `part`, and its free inputs for `spend` (zeros when `None`; the structure never depends
/// on it). Returns the builder before `finish`, so a too-large shape can still be counted.
pub fn build(shape: Shape, part: Part, spend: Option<&Spend>) -> (Builder, Vec<bool>, Vec<Src>, Vec<Src>) {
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
    if part == Part::Input {
        assert!(shape.inputs == 1 && shape.outputs == 0 && shape.withdrawals == 0, "an input proof is 1×0×0");
    }
    let mut builder = Builder::with_capacity(1 << 22);
    let mut a = Alloc { b: &mut builder, bits: Vec::new() };
    let asset = a.bits_of(&spend.asset);
    let bind = a.bits_of(&spend.bind);
    let mut must_be_zero: Vec<Src> = Vec::new();
    let mut digest_msg: Vec<Src> = Vec::new();
    let mut root: Option<Vec<Src>> = None;
    let mut sum_in: Vec<Src> = vec![];

    // The skew-MMR frontier, once per proof: its roots are what every input's path must end at.
    let mut frontier: Vec<Vec<Src>> = vec![];
    if part != Part::Balance && shape.acc == Acc::SkewMmr {
        frontier = (0..shape.depth).map(|k| a.bits_of(&spend.roots[k])).collect();
        root = Some(keccak256_bits(a.b, &frontier.concat()));
    }

    for note in &spend.inputs {
        if part == Part::Balance {
            // Open the input's link: its amount enters the sum.
            let amount = a.bits_of(&note.amount.to_be_bytes());
            let blind = a.bits_of(&note.blind);
            let link = keccak256_bits(a.b, &[&asset[..], &amount, &blind].concat());
            sum_in = add(a.b, &sum_in, &amount_le(&amount));
            digest_msg.extend(link);
            continue;
        }
        let nk = a.bits_of(&note.nk);
        let paddr = a.bits_of(&note.policy_address);
        let pwit = a.bits_of(&note.policy_witness);
        let amount = a.bits_of(&note.amount.to_be_bytes());
        let random = a.bits_of(&note.random);
        let npk = keccak256_bits(a.b, &nk);
        let policy_hash = keccak256_bits(a.b, &[&paddr[..], &pwit].concat());
        let cm = keccak256_bits(a.b, &[&asset[..], &amount, &policy_hash, &npk, &random].concat());
        let nf = keccak256_bits(a.b, &[&nk[..], &cm].concat());
        match shape.acc {
            Acc::Merkle => {
                let mut node = cm;
                for level in 0..shape.depth {
                    let sibling = a.bits_of(&note.siblings[level]);
                    let direction = a.bit((note.directions >> level) & 1 == 1);
                    let (left, right) = order(a.b, &node, &sibling, direction);
                    node = keccak256_bits(a.b, &[left, right].concat());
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
            }
            Acc::SkewMmr => {
                let mmr = &note.mmr;
                let c0 = a.bits_of(&mmr.children.0);
                let c1 = a.bits_of(&mmr.children.1);
                let mut node = keccak256_bits(a.b, &[&cm[..], &c0, &c1].concat());
                let mut live = Src::One;
                for level in 0..shape.depth {
                    let step = mmr.steps.get(level).cloned().unwrap_or_default();
                    let element = a.bits_of(&step.element);
                    let sibling = a.bits_of(&step.sibling);
                    let right = a.bit(step.right);
                    let active = a.bit(level < mmr.steps.len());
                    // A path is a prefix of the levels: no step after an idle one.
                    must_be_zero.push(and_not(a.b, live, active));
                    live = active;
                    let (left, right) = order(a.b, &node, &sibling, right);
                    let up = keccak256_bits(a.b, &[&element[..], &left, &right].concat());
                    // node = active ? up : node, as χ(node, ¬active, up ⊕ node).
                    let idle = a.b.not(active);
                    for i in 0..256 {
                        let d = a.b.xor(up[i], node[i]);
                        node[i] = a.b.chi(node[i], idle, d);
                    }
                }
                // Exactly one tree, and the path ends at its root.
                let mut seen = Src::Zero;
                let mut chosen = vec![Src::Zero; 256];
                for (k, r) in frontier.iter().enumerate() {
                    let t = a.bit(k == mmr.tree);
                    let skip = a.b.not(t);
                    // t ∧ seen, as χ(0, ¬t, seen): a second tree.
                    let twice = a.b.chi(Src::Zero, skip, seen);
                    must_be_zero.push(twice);
                    seen = or(a.b, seen, t);
                    for i in 0..256 {
                        let bit = a.b.chi(Src::Zero, skip, r[i]);
                        chosen[i] = or(a.b, chosen[i], bit);
                    }
                }
                let none = a.b.not(seen);
                must_be_zero.push(none);
                for i in 0..256 {
                    let d = a.b.xor(chosen[i], node[i]);
                    must_be_zero.push(d);
                }
            }
        }
        digest_msg.extend(nf);
        digest_msg.extend(paddr);
        if part == Part::Input {
            let blind = a.bits_of(&note.blind);
            let link = keccak256_bits(a.b, &[&asset[..], &amount, &blind].concat());
            digest_msg.extend(link);
        } else {
            sum_in = add(a.b, &sum_in, &amount_le(&amount));
        }
    }
    if part != Part::Input {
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
    }
    let flag = must_be_zero.into_iter().fold(Src::Zero, |acc, bit| or(a.b, acc, bit));
    digest_msg.extend(bind);
    digest_msg.push(flag);
    digest_msg.extend([Src::Zero; 7]);
    let y = keccak256_bits(a.b, &digest_msg);
    let bits = a.bits;
    let root = match part {
        Part::Balance => vec![Src::Zero; 256],
        _ => root.expect("an input"),
    };
    (builder, bits, y, root)
}

/// The fewest rows, as a power of two, that fit `gates` rows of gates and what [`Builder::finish`] adds.
pub fn log_rows_for(gates: usize) -> usize {
    ((gates + FINISH_ROWS).next_power_of_two().trailing_zeros() as usize).max(MIN_LOG_ROWS)
}

/// Rows the gates of `shape`'s `part` use before the public packing rows.
pub fn rows(shape: Shape, part: Part) -> usize {
    build(shape, part, None).0.len()
}

/// The Keccak-f permutations `shape`'s whole spend computes in one proof.
pub fn permutations(shape: Shape) -> usize {
    let digest_bytes = 52 * shape.inputs
        + 32 * shape.outputs
        + 16 * shape.withdrawals
        + if shape.withdrawals > 0 { 20 } else { 0 }
        + 33;
    let membership = match shape.acc {
        Acc::Merkle => shape.depth,
        // The note's node, `depth` steps; the frontier's hash once per proof.
        Acc::SkewMmr => 1 + shape.depth,
    };
    let frontier = match shape.acc {
        Acc::Merkle => 0,
        Acc::SkewMmr => 32 * shape.depth / RATE + 1,
    };
    shape.inputs * (4 + membership) + shape.outputs + frontier + digest_bytes / RATE + 1
}

/// The finished circuit of `shape`'s `part`, at the fewest rows that fit (panics past `2^MAX_LOG_ROWS`).
pub fn circuit_of(shape: Shape, part: Part) -> Circuit {
    let (b, _, y, root) = build(shape, part, None);
    let log_rows = log_rows_for(b.len());
    assert!(log_rows <= MAX_LOG_ROWS, "{shape:?} {part:?} needs 2^{log_rows} rows; the layouts stop at 2^{MAX_LOG_ROWS}");
    b.finish(log_rows, &public_words(&y, &root))
}

/// The finished circuit of `shape`'s whole spend.
pub fn circuit(shape: Shape) -> Circuit {
    circuit_of(shape, Part::Full)
}

/// The free inputs of [`circuit_of`]`(spend.shape(), part)` for `spend` (for [`Part::Input`], a
/// [`Spend::only_input`]).
pub fn inputs_of(spend: &Spend, part: Part) -> Vec<bool> {
    build(spend.shape(), part, Some(spend)).1
}

/// The free inputs of [`circuit`]`(spend.shape())` for `spend`.
pub fn inputs(spend: &Spend) -> Vec<bool> {
    inputs_of(spend, Part::Full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{anchor_cell, anchor_values};
    use primitives::test_rng::Rng;

    /// A random spend; a skew-MMR one in a 30-element accumulator, so a depth of 6 holds its paths and frontier.
    fn spend(shape: Shape) -> Spend {
        let mut rng = Rng::new(0x71A7);
        random_spend_with(shape, 30, || rng.next_u64())
    }

    /// The circuit of `part` on `s` computes `s`'s statement for `part` (all its constraints hold).
    fn computes(s: &Spend, part: Part) -> bool {
        let (b, bits, y, root) = build(s.shape(), part, Some(s));
        let log_rows = log_rows_for(b.len());
        let c = b.finish(log_rows, &public_words(&y, &root));
        let cells = c.cells(&bits);
        assert_eq!(c.check_k(&cells), Ok(()));
        assert!(c.errors_have_their_own_poles());
        let words = anchor_values(&s.statement_of(part).words());
        (0..words.len()).all(|k| cells[anchor_cell(k)] == words[k])
    }

    /// A small shape: the circuit computes the native statement, and an unbalanced spend raises the flag.
    #[test]
    fn small_spend_matches_native() {
        let shape = Shape { inputs: 2, outputs: 1, withdrawals: 1, depth: 1, acc: Acc::Merkle };
        let s = spend(shape);
        assert!(computes(&s, Part::Full));
        let mut bad = s.clone();
        bad.withdrawals[0] += 1;
        assert!(!computes(&bad, Part::Full), "flag must move y");
    }

    /// Tint's skew-MMR: two notes spread in a real `skew-mmr` accumulator, proven against its frontier.
    #[test]
    fn skew_mmr_spend_matches_native() {
        let shape = Shape { inputs: 2, outputs: 1, withdrawals: 1, depth: 6, acc: Acc::SkewMmr };
        let s = spend(shape);
        assert!(s.inputs.iter().all(|i| !i.mmr.steps.is_empty()), "real paths");
        assert!(computes(&s, Part::Full));
    }

    /// A forged skew-MMR path raises the flag, whichever part of it is wrong.
    #[test]
    fn skew_mmr_rejects_forgeries() {
        let shape = Shape { inputs: 1, outputs: 1, withdrawals: 0, depth: 6, acc: Acc::SkewMmr };
        let s = spend(shape);
        let forge = |f: &dyn Fn(&mut Spend)| {
            let mut bad = s.clone();
            f(&mut bad);
            !computes(&bad, Part::Full)
        };
        assert!(forge(&|b| b.inputs[0].mmr.steps[0].sibling[0] ^= 1), "a wrong sibling");
        assert!(forge(&|b| b.inputs[0].mmr.steps[0].element[3] ^= 1), "a wrong step element");
        assert!(forge(&|b| b.inputs[0].mmr.steps[0].right ^= true), "a flipped direction");
        assert!(forge(&|b| { b.inputs[0].mmr.steps.pop(); }), "a truncated path");
        assert!(forge(&|b| b.inputs[0].mmr.children.0[0] ^= 1), "a wrong child");
        assert!(forge(&|b| b.inputs[0].mmr.tree = (b.inputs[0].mmr.tree + 1) % 6), "another tree");
        assert!(forge(&|b| b.inputs[0].nk[0] ^= 1), "another owner's key");
        // A frontier the contract does not hold moves the statement's root.
        let mut other = s.clone();
        let t = other.inputs[0].mmr.tree;
        other.roots[t][0] ^= 1;
        assert_ne!(other.statement().root, s.statement().root);
    }

    /// A split spend: each input proof and the balance proof compute their statements; an unbalanced spend raises the
    /// balance proof's flag; the links hide nothing the balance proof does not open.
    #[test]
    fn split_spend_matches_native() {
        for acc in [Acc::Merkle, Acc::SkewMmr] {
            let shape = Shape { inputs: 3, outputs: 2, withdrawals: 1, depth: 6, acc };
            let s = spend(shape);
            for k in 0..shape.inputs {
                assert!(computes(&s.only_input(k), Part::Input), "{acc:?} input {k}");
            }
            assert!(computes(&s, Part::Balance), "{acc:?} balance");
            let mut bad = s.clone();
            bad.outputs[0].amount += 1;
            assert!(!computes(&bad, Part::Balance), "{acc:?}: unbalanced");
            // An input proof's link commits to its amount: another amount is another link.
            let mut moved = s.clone();
            moved.inputs[0].amount += 1;
            assert_ne!(moved.inputs[0].link(&s.asset), s.inputs[0].link(&s.asset));
        }
    }

    #[test]
    fn row_counts() {
        let full = |i, o, w, d| Shape { inputs: i, outputs: o, withdrawals: w, depth: d, acc: Acc::Merkle };
        let mmr = |i, o, w| Shape { inputs: i, outputs: o, withdrawals: w, depth: MMR_MAX_DEPTH, acc: Acc::SkewMmr };
        for shape in [full(1, 1, 0, 32), full(1, 1, 0, 30), full(1, 1, 1, 32), full(1, 1, 1, 29), full(5, 5, 2, 32)] {
            let r = rows(shape, Part::Full);
            println!("{shape:?}: {r} rows (2^{}), {} permutations", log_rows_for(r), permutations(shape));
        }
        for shape in [mmr(1, 1, 0), mmr(1, 1, 1), mmr(5, 5, 2)] {
            let r = rows(shape, Part::Full);
            println!("{shape:?}: {r} rows (2^{}), {} permutations", log_rows_for(r), permutations(shape));
            let (i, b) = (rows(shape.input_part(), Part::Input), rows(shape.balance_part(), Part::Balance));
            println!("  split: input {i} rows (2^{}), balance {b} rows (2^{})", log_rows_for(i), log_rows_for(b));
        }
    }
}
