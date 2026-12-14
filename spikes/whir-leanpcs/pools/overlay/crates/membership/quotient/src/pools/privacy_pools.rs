// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0). Synthetic inputs only. Not audited.
//! The Privacy Pools withdrawal: `0xbow-io/privacy-pools-core` at `6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a`,
//! `packages/circuits/circuits/withdraw.circom` (`Withdraw(32)`), `commitment.circom` and `merkleTree.circom`.
//!
//! With `H` Keccak-256 and every value a 32-byte word:
//!
//! - `existingNullifierHash = H(existingNullifier)`;
//! - `precommitment = H(nullifier | secret)` and `commitment = H(value | label | precommitment)`, for the existing
//!   commitment and for the new one;
//! - two inclusion proofs in lean incremental Merkle trees, the existing commitment in the state tree and the label
//!   in the association-set tree. Each has as many levels as the tree's maximum depth. A level computes
//!   `H(left | right)`, the node on the right where the bit of the leaf index is one, and keeps the node unchanged
//!   where the sibling is zero: this is how the original lets one circuit serve a tree whose depth grows. The
//!   declared depths are public and are only compared with the maximum, as in the original;
//! - `existingValue = remainingValue + withdrawnValue`, both terms below `2^128`;
//! - `existingNullifier` differs from `newNullifier`;
//! - `y = H(newCommitmentHash | existingNullifierHash | withdrawnValue | stateRoot | stateTreeDepth | ASPRoot |
//!   ASPTreeDepth | context | flags[1])`: the original's eight public signals in the verifier's order, and one flag
//!   byte;
//! - `root` is the state root.
//!
//! The flag byte carries three checks: the two declared depths are at most the maximum, and the nullifiers differ.

use super::trees::lean_root;
use super::{Built, Cs, Word, h, permutations_of, word_bits, word_of};
use crate::circuit::Src;
use crate::statement::Statement;

/// The maximum depth of both trees (`Withdraw(32)`, `MAX_TREE_DEPTH` in `State.sol`).
pub const MAX_DEPTH: usize = 32;

/// The bits of the withdrawn and of the remaining value (`Num2Bits(128)`).
pub const VALUE_BITS: usize = 128;

/// The bits of a declared depth (`LessEqThan(6)`).
pub const DEPTH_BITS: usize = 6;

/// A leaf's place in a lean tree, as the circuit takes it.
#[derive(Clone, Debug)]
pub struct Path {
    /// One sibling for each level of the circuit: the proof's, then zeros.
    pub siblings: Vec<Word>,
    /// Bit `i` set when the node is the right child at level `i`.
    pub index: u64,
    /// The tree's depth as declared in public (`stateTreeDepth`, `ASPTreeDepth`).
    pub declared_depth: u8,
}

/// What the prover knows, and the public values that are inputs.
#[derive(Clone, Debug)]
pub struct Withdrawal {
    pub withdrawn_value: u128,
    pub context: Word,
    pub label: Word,
    pub existing_value: u128,
    pub existing_nullifier: Word,
    pub existing_secret: Word,
    pub new_nullifier: Word,
    pub new_secret: Word,
    pub state: Path,
    pub asp: Path,
}

/// The original's public signals, in the verifier's order (`ProofLib.WithdrawProof.pubSignals`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub new_commitment_hash: Word,
    pub existing_nullifier_hash: Word,
    pub withdrawn_value: Word,
    pub state_root: Word,
    pub state_tree_depth: Word,
    pub asp_root: Word,
    pub asp_tree_depth: Word,
    pub context: Word,
}

pub fn nullifier_hash(nullifier: &Word) -> Word {
    h(&[nullifier])
}

pub fn precommitment(nullifier: &Word, secret: &Word) -> Word {
    h(&[nullifier, secret])
}

pub fn commitment(value: &Word, label: &Word, nullifier: &Word, secret: &Word) -> Word {
    h(&[value, label, &precommitment(nullifier, secret)])
}

impl Public {
    /// What the contract hashes into `y`: the eight signals, then the flag byte as zero. 257 bytes.
    pub fn digest_preimage(&self) -> Vec<u8> {
        let mut message = [
            self.new_commitment_hash,
            self.existing_nullifier_hash,
            self.withdrawn_value,
            self.state_root,
            self.state_tree_depth,
            self.asp_root,
            self.asp_tree_depth,
            self.context,
        ]
        .concat();
        message.push(0);
        message
    }

    /// The statement the contract checks a proof against.
    pub fn statement(&self) -> Statement {
        Statement { y: h(&[&self.digest_preimage()]), root: self.state_root }
    }
}

impl Withdrawal {
    pub fn existing_commitment(&self) -> Word {
        commitment(&word_of(self.existing_value), &self.label, &self.existing_nullifier, &self.existing_secret)
    }

    /// The public signals a prover sends with this withdrawal: the roots its paths reach and the new commitment of
    /// what an honest subtraction leaves, whether or not the withdrawal is valid.
    pub fn public(&self) -> Public {
        let remaining = word_of(self.existing_value.wrapping_sub(self.withdrawn_value));
        Public {
            new_commitment_hash: commitment(&remaining, &self.label, &self.new_nullifier, &self.new_secret),
            existing_nullifier_hash: nullifier_hash(&self.existing_nullifier),
            withdrawn_value: word_of(self.withdrawn_value),
            state_root: lean_root(&self.existing_commitment(), self.state.index, &self.state.siblings),
            state_tree_depth: word_of(self.state.declared_depth as u128),
            asp_root: lean_root(&self.label, self.asp.index, &self.asp.siblings),
            asp_tree_depth: word_of(self.asp.declared_depth as u128),
            context: self.context,
        }
    }

    /// A withdrawal of zeros for trees of these maximum depths: the circuit's shape does not depend on the values.
    pub fn placeholder(state_depth: usize, asp_depth: usize) -> Self {
        let path = |depth: usize| Path { siblings: vec![[0; 32]; depth], index: 0, declared_depth: 0 };
        Self {
            withdrawn_value: 0,
            context: [0; 32],
            label: [0; 32],
            existing_value: 0,
            existing_nullifier: [0; 32],
            existing_secret: [0; 32],
            new_nullifier: [0; 32],
            new_secret: [0; 32],
            state: path(state_depth),
            asp: path(asp_depth),
        }
    }
}

/// The Keccak-256 calls: the existing commitment's three, the new one's two, one a level of each tree, the public
/// digest; and one more with `unused_hash` ([`build_with`]).
pub const fn hashes(state_depth: usize, asp_depth: usize, unused_hash: bool) -> usize {
    3 + 2 + state_depth + asp_depth + 1 + unused_hash as usize
}

/// The Keccak-f permutations: one a call, but the digest's, which is longer than a block.
pub const fn permutations(state_depth: usize, asp_depth: usize, unused_hash: bool) -> usize {
    hashes(state_depth, asp_depth, unused_hash) - 1 + permutations_of(8 * 32 + 1)
}

/// `LeanIMTInclusionProof(maxDepth)`: the root of `leaf`'s path, and its declared depth's bits. Requires the
/// declared depth to be at most the number of levels.
fn inclusion(cs: &mut Cs, leaf: &[Src], path: &Path) -> (Vec<Src>, Vec<Src>) {
    let max_depth = path.siblings.len();
    // LessEqThan(6) of actualDepth and maxDepth.
    let declared = cs.uint(path.declared_depth as u128, DEPTH_BITS);
    let too_deep = cs.above(&declared, max_depth as u64);
    cs.require_zero(too_deep);
    // Num2Bits(maxDepth) of leafIndex.
    let index = cs.uint(path.index as u128, max_depth);
    let mut node = leaf.to_vec();
    for (level, sibling) in path.siblings.iter().enumerate() {
        let sibling = cs.bytes(sibling);
        // MultiMux1 and Poseidon(2).
        let hash = cs.merkle_level(&node, &sibling, index[level]);
        // IsZero of the sibling, and the choice between the hash and the node.
        let present = cs.any(&sibling);
        node = cs.select(present, &hash, &node);
    }
    (node, declared)
}

/// The withdrawal circuit for the maximum depths of `w`'s two paths, with `w` as its witness.
pub fn build(w: &Withdrawal) -> Built {
    build_with(w, false)
}

/// [`build`], and with `unused_hash` the hash of the new nullifier, which the original computes and discards
/// (`_ <== newCommitmentHasher.nullifierHash`): it constrains nothing, and [`build`] leaves it out.
pub fn build_with(w: &Withdrawal, unused_hash: bool) -> Built {
    let (state_depth, asp_depth) = (w.state.siblings.len(), w.asp.siblings.len());
    let mut cs = Cs::new(permutations(state_depth, asp_depth, unused_hash));
    // 5. Num2Bits(128) of the withdrawn value and of the remaining value. The original takes the existing value
    // and subtracts; here the existing value is the sum of the two range-checked values, the same relation.
    let withdrawn = cs.uint(w.withdrawn_value, VALUE_BITS);
    let remaining = cs.uint(w.existing_value.wrapping_sub(w.withdrawn_value), VALUE_BITS);
    let existing = cs.add(&remaining, &withdrawn);
    let label = cs.bytes(&w.label);
    let existing_nullifier = cs.bytes(&w.existing_nullifier);
    let existing_secret = cs.bytes(&w.existing_secret);
    let new_nullifier = cs.bytes(&w.new_nullifier);
    let new_secret = cs.bytes(&w.new_secret);
    let context = cs.bytes(&w.context);

    // 1. and 2. The existing commitment and its nullifier hash.
    let existing_nullifier_hash = cs.keccak(&existing_nullifier);
    let precommitment = cs.keccak(&[&existing_nullifier[..], &existing_secret].concat());
    let existing_commitment = cs.keccak(&[&word_bits(&existing)[..], &label, &precommitment].concat());
    // 3. The existing commitment is in the state tree.
    let (state_root, state_tree_depth) = inclusion(&mut cs, &existing_commitment, &w.state);
    // 4. The label is in the association-set tree.
    let (asp_root, asp_tree_depth) = inclusion(&mut cs, &label, &w.asp);
    // 6. The existing and the new nullifier differ.
    let differences: Vec<Src> = (0..256).map(|i| cs.xor(existing_nullifier[i], new_nullifier[i])).collect();
    let differ = cs.any(&differences);
    let same = cs.not(differ);
    cs.require_zero(same);
    // 7. and 8. The new commitment.
    let new_precommitment = cs.keccak(&[&new_nullifier[..], &new_secret].concat());
    let new_commitment = cs.keccak(&[&word_bits(&remaining)[..], &label, &new_precommitment].concat());
    if unused_hash {
        let _ = cs.keccak(&new_nullifier);
    }
    // 9. The context, and every other public signal, in the digest.
    let mut message = [
        &new_commitment[..],
        &existing_nullifier_hash,
        &word_bits(&withdrawn),
        &state_root,
        &word_bits(&state_tree_depth),
        &asp_root,
        &word_bits(&asp_tree_depth),
        &context,
    ]
    .concat();
    message.extend(cs.flag_byte());
    let y = cs.keccak(&message);
    let built = cs.finish(y, state_root);
    assert_eq!(
        (built.permutations, built.hashes),
        (permutations(state_depth, asp_depth, unused_hash), hashes(state_depth, asp_depth, unused_hash))
    );
    built
}

/// A valid withdrawal with made-up values whose two paths have a made-up, nonzero sibling at every level
/// ([`super::made_up_siblings`]): trees at their maximum depths, where every level hashes.
pub fn sample(state_depth: usize, asp_depth: usize, mut next: impl FnMut() -> u64) -> Withdrawal {
    let mut word = || -> Word { std::array::from_fn(|_| next() as u8) };
    let existing_value = u128::from_be_bytes(word()[..16].try_into().unwrap()) >> 40;
    let mut path = |depth: usize| Path {
        siblings: (0..depth).map(|_| word().map(|byte| byte | 1)).collect(),
        index: u64::from_be_bytes(word()[..8].try_into().unwrap()) & ((1u64 << depth) - 1),
        declared_depth: depth as u8,
    };
    let (state, asp) = (path(state_depth), path(asp_depth));
    Withdrawal {
        withdrawn_value: existing_value / 3,
        context: word(),
        label: word(),
        existing_value,
        existing_nullifier: word(),
        existing_secret: word(),
        new_nullifier: word(),
        new_secret: word(),
        state,
        asp,
    }
}

#[cfg(test)]
mod tests {
    use super::super::trees::LeanTree;
    use super::*;
    use primitives::test_rng::Rng;

    const TEST_DEPTH: usize = 5;

    /// Real lean trees: `state_leaves` commitments with the withdrawal's at `state_at`, and `asp_leaves` labels with
    /// the withdrawal's at `asp_at`; the circuit is for trees of up to `TEST_DEPTH` levels.
    fn fixture(state_leaves: usize, state_at: usize, asp_leaves: usize, asp_at: usize) -> (Withdrawal, Word, Word) {
        let mut rng = Rng::new(0x0b0e + (state_leaves * 64 + asp_leaves) as u64);
        let mut w = sample(TEST_DEPTH, TEST_DEPTH, || rng.next_u64());
        let mut place = |leaves: usize, at: usize, leaf: Word| {
            let mut all: Vec<Word> = (0..leaves).map(|_| std::array::from_fn(|_| rng.next_u64() as u8)).collect();
            all[at] = leaf;
            let tree = LeanTree::new(&all);
            let proof = tree.proof(at);
            let mut siblings = proof.siblings;
            siblings.resize(TEST_DEPTH, [0; 32]);
            (Path { siblings, index: proof.index, declared_depth: tree.depth() as u8 }, tree.root())
        };
        let (state, state_root) = place(state_leaves, state_at, w.existing_commitment());
        let (asp, asp_root) = place(asp_leaves, asp_at, w.label);
        w.state = state;
        w.asp = asp;
        (w, state_root, asp_root)
    }

    /// The statement a witness reaches is the one the contract computes from these public signals.
    fn accepts(w: &Withdrawal, public: &Public) -> bool {
        build(w).evaluate() == public.statement()
    }

    /// Trees of several sizes, so of several depths below the circuit's maximum, with the leaf where its path
    /// misses siblings (the last leaf of an odd level), and a tree at the maximum depth.
    #[test]
    fn honest_withdrawals_reach_the_contract_statement() {
        for (state_leaves, state_at, asp_leaves, asp_at) in
            [(1, 0, 1, 0), (2, 1, 3, 2), (5, 4, 7, 3), (11, 10, 2, 0), (20, 7, 32, 31), (32, 0, 17, 16)]
        {
            let (w, state_root, asp_root) = fixture(state_leaves, state_at, asp_leaves, asp_at);
            let public = w.public();
            assert_eq!((public.state_root, public.asp_root), (state_root, asp_root), "the paths reach the trees' roots");
            assert_eq!(public.state_tree_depth, word_of(state_leaves.next_power_of_two().ilog2() as u128));
            assert!(accepts(&w, &public), "{state_leaves} and {asp_leaves} leaves");
        }
        // The whole value withdrawn, and nothing withdrawn.
        let (mut w, _, _) = fixture(5, 4, 7, 3);
        for withdrawn in [w.existing_value, 0] {
            w.withdrawn_value = withdrawn;
            assert!(accepts(&w, &w.public()));
        }
    }

    #[test]
    fn a_wrong_merkle_path_is_rejected() {
        let (w, state_root, asp_root) = fixture(11, 6, 9, 2);
        let public = w.public();
        // The state tree: a wrong sibling, a wrong side, a commitment that is not in the tree.
        let mut bad = w.clone();
        bad.state.siblings[1][0] ^= 1;
        assert_ne!(build(&bad).evaluate().root, state_root);
        let mut bad = w.clone();
        bad.state.index ^= 2;
        assert_ne!(build(&bad).evaluate().root, state_root);
        let mut bad = w.clone();
        bad.existing_secret[0] ^= 1;
        assert_ne!(build(&bad).evaluate().root, state_root);
        // A sibling zeroed out skips its level.
        let mut bad = w.clone();
        bad.state.siblings[0] = [0; 32];
        assert_ne!(build(&bad).evaluate().root, state_root);
        // The association-set tree's root is in the digest: a wrong sibling there, or a label that is not in the
        // set, gives a root that is not the one the contract hashes.
        let mut bad = w.clone();
        bad.asp.siblings[2][31] ^= 1;
        assert_ne!(bad.public().asp_root, asp_root);
        assert_eq!(build(&bad).evaluate().root, state_root);
        assert!(!accepts(&bad, &public));
        let mut bad = w.clone();
        bad.asp.index ^= 1;
        assert!(!accepts(&bad, &public));
        // Another label: the commitment changes with it, so both roots do.
        let mut bad = w.clone();
        bad.label[5] ^= 1;
        let got = build(&bad).evaluate();
        assert_ne!(got.root, state_root);
        assert_ne!(bad.public().asp_root, asp_root);
    }

    #[test]
    fn a_wrong_nullifier_is_rejected() {
        let (w, state_root, _) = fixture(11, 6, 9, 2);
        let public = w.public();
        // A public nullifier hash that is not the hash of the commitment's nullifier.
        let mut claimed = public.clone();
        claimed.existing_nullifier_hash[0] ^= 1;
        assert!(!accepts(&w, &claimed));
        // Another nullifier in the witness: another commitment, which is not in the tree.
        let mut bad = w.clone();
        bad.existing_nullifier[0] ^= 1;
        assert_ne!(bad.public().existing_nullifier_hash, public.existing_nullifier_hash);
        assert_ne!(build(&bad).evaluate().root, state_root);
        // The new commitment reuses the existing nullifier: the flag is raised.
        let mut bad = w.clone();
        bad.new_nullifier = bad.existing_nullifier;
        let got = build(&bad).evaluate();
        assert_eq!(got.root, state_root);
        assert_ne!(got.y, bad.public().statement().y);
    }

    #[test]
    fn a_wrong_amount_is_rejected() {
        let (w, state_root, _) = fixture(11, 6, 9, 2);
        // More than the commitment holds: the remaining value wraps to a number of 128 bits, and the sum the circuit
        // commits is 2^128 more than the value in the tree.
        let mut bad = w.clone();
        bad.withdrawn_value = w.existing_value + 1;
        assert_eq!(bad.public().state_root, state_root, "the prover names the known root");
        assert_ne!(build(&bad).evaluate().root, state_root);
        assert!(!accepts(&bad, &bad.public()));
        assert!(!accepts(&bad, &w.public()));
        // A withdrawn value above 128 bits in the calldata: the circuit hashes 128 bits.
        let mut claimed = w.public();
        claimed.withdrawn_value[15] = 1;
        assert!(!accepts(&w, &claimed));
        // A withdrawn value other than the one subtracted.
        let mut claimed = w.public();
        claimed.withdrawn_value = word_of(w.withdrawn_value + 1);
        assert!(!accepts(&w, &claimed));
        // A new commitment that keeps more than what remains.
        let mut claimed = w.public();
        claimed.new_commitment_hash = commitment(&word_of(w.existing_value), &w.label, &w.new_nullifier, &w.new_secret);
        assert!(!accepts(&w, &claimed));
        // A commitment of another value than the one in the tree.
        let mut bad = w.clone();
        bad.existing_value += 1;
        assert_ne!(build(&bad).evaluate().root, state_root);
    }

    #[test]
    fn a_declared_depth_above_the_maximum_is_rejected() {
        let (w, state_root, _) = fixture(11, 6, 9, 2);
        for (state, asp) in [(TEST_DEPTH as u8 + 1, 4), (4, 63), (TEST_DEPTH as u8 + 1, TEST_DEPTH as u8 + 1)] {
            let mut bad = w.clone();
            (bad.state.declared_depth, bad.asp.declared_depth) = (state, asp);
            let got = build(&bad).evaluate();
            assert_eq!(got.root, state_root);
            assert_ne!(got.y, bad.public().statement().y, "{state}, {asp}");
        }
        // Any declared depth up to the maximum passes, as in the original, which does not use it otherwise.
        let mut odd = w.clone();
        (odd.state.declared_depth, odd.asp.declared_depth) = (0, TEST_DEPTH as u8);
        assert!(accepts(&odd, &odd.public()));
        // The declared depths are public: other values in the calldata change the digest.
        let mut claimed = w.public();
        claimed.state_tree_depth[31] ^= 1;
        assert!(!accepts(&w, &claimed));
    }

    #[test]
    fn the_proof_is_bound_to_the_public_signals() {
        let (w, _, _) = fixture(11, 6, 9, 2);
        let public = w.public();
        for field in 0..8 {
            let mut claimed = public.clone();
            let words = [
                &mut claimed.new_commitment_hash,
                &mut claimed.existing_nullifier_hash,
                &mut claimed.withdrawn_value,
                &mut claimed.state_root,
                &mut claimed.state_tree_depth,
                &mut claimed.asp_root,
                &mut claimed.asp_tree_depth,
                &mut claimed.context,
            ];
            words.into_iter().nth(field).unwrap()[31] ^= 2;
            assert!(!accepts(&w, &claimed), "signal {field}");
        }
    }

    /// The hash the original computes and discards changes the counts and nothing else.
    #[test]
    fn the_unused_hash_changes_nothing_but_the_counts() {
        let (w, _, _) = fixture(5, 4, 7, 3);
        let (without, with) = (build(&w), build_with(&w, true));
        assert_eq!((with.hashes, with.permutations), (without.hashes + 1, without.permutations + 1));
        assert_eq!(with.evaluate(), without.evaluate());
    }

    #[test]
    fn counts() {
        let built = build(&Withdrawal::placeholder(MAX_DEPTH, MAX_DEPTH));
        assert_eq!((built.hashes, built.permutations), (70, 71));
        println!("Privacy Pools withdrawal, depths {MAX_DEPTH} and {MAX_DEPTH}: {} rows, 2^{}", built.rows(), built.log_rows());
    }
}
