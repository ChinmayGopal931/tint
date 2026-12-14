// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0). Synthetic inputs only. Not audited.
//! Tornado Cash's withdrawal: `tornadocash/tornado-core` at `1ef6a263ac6a0e476d063fcb269a9df65a1bd56a`,
//! `circuits/withdraw.circom` (`Withdraw(20)`) and `circuits/merkleTree.circom`.
//!
//! With `H` Keccak-256:
//!
//! - `commitment = H(nullifier[31] | secret[31])`, the 62 bytes the original's `Pedersen(496)` hashes;
//! - `nullifierHash = H(nullifier[31])`, the 31 bytes the original's `Pedersen(248)` hashes;
//! - `levels` times `node = H(left | right)`, for the original's `MiMCSponge(2, 1)`, the node on the right where
//!   `pathIndices` is one;
//! - `root` is the last node;
//! - `y = H(root | nullifierHash | recipient | relayer | fee | refund)`, six words, the original's six public
//!   signals in the order `Tornado.sol` passes them to its verifier.
//!
//! No check needs a flag: every constraint of the original is a range that holds by construction or an equality
//! with a public signal.

use super::trees::fixed_root;
use super::{Built, Cs, Word, h, permutations_of};
use crate::statement::Statement;

/// The depth of the deployed trees (`Withdraw(20)`, `MERKLE_TREE_HEIGHT=20`).
pub const DEPTH: usize = 20;

/// What the prover knows, and the four values the proof is bound to.
#[derive(Clone, Debug)]
pub struct Withdrawal {
    /// 248 bits, as the original's `Num2Bits(248)` has it.
    pub nullifier: [u8; 31],
    /// 248 bits.
    pub secret: [u8; 31],
    pub path_elements: Vec<Word>,
    /// `pathIndices`: bit `i` set when the node is the right child at level `i`.
    pub path_indices: u64,
    pub recipient: Word,
    pub relayer: Word,
    pub fee: Word,
    pub refund: Word,
}

/// The original's public signals, in its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub root: Word,
    pub nullifier_hash: Word,
    pub recipient: Word,
    pub relayer: Word,
    pub fee: Word,
    pub refund: Word,
}

pub fn commitment(nullifier: &[u8; 31], secret: &[u8; 31]) -> Word {
    h(&[nullifier, secret])
}

pub fn nullifier_hash(nullifier: &[u8; 31]) -> Word {
    h(&[nullifier])
}

impl Public {
    /// What the contract hashes into `y`: 192 bytes.
    pub fn digest_preimage(&self) -> Vec<u8> {
        [self.root, self.nullifier_hash, self.recipient, self.relayer, self.fee, self.refund].concat()
    }

    /// The statement the contract checks a proof against.
    pub fn statement(&self) -> Statement {
        Statement { y: h(&[&self.digest_preimage()]), root: self.root }
    }
}

impl Withdrawal {
    /// The public signals an honest prover sends with this withdrawal.
    pub fn public(&self) -> Public {
        Public {
            root: fixed_root(&commitment(&self.nullifier, &self.secret), self.path_indices, &self.path_elements),
            nullifier_hash: nullifier_hash(&self.nullifier),
            recipient: self.recipient,
            relayer: self.relayer,
            fee: self.fee,
            refund: self.refund,
        }
    }

    /// A withdrawal of zeros with a path of `depth` levels: the circuit's shape does not depend on the values.
    pub fn placeholder(depth: usize) -> Self {
        Self {
            nullifier: [0; 31],
            secret: [0; 31],
            path_elements: vec![[0; 32]; depth],
            path_indices: 0,
            recipient: [0; 32],
            relayer: [0; 32],
            fee: [0; 32],
            refund: [0; 32],
        }
    }
}

/// The Keccak-f permutations of the circuit for a tree of `depth` levels.
pub const fn permutations(depth: usize) -> usize {
    2 + depth + permutations_of(6 * 32)
}

/// The Keccak-256 calls: the commitment, the nullifier hash, one a level, the public digest.
pub const fn hashes(depth: usize) -> usize {
    3 + depth
}

/// The withdrawal circuit for `w`'s depth, with `w` as its witness.
pub fn build(w: &Withdrawal) -> Built {
    let depth = w.path_elements.len();
    let mut cs = Cs::new(permutations(depth));
    // CommitmentHasher: Num2Bits(248) twice, Pedersen(496), Pedersen(248).
    let nullifier = cs.bytes(&w.nullifier);
    let secret = cs.bytes(&w.secret);
    let commitment = cs.keccak(&[&nullifier[..], &secret].concat());
    let nullifier_hash = cs.keccak(&nullifier);
    // MerkleTreeChecker(levels): DualMux and HashLeftRight a level.
    let mut node = commitment;
    for (level, element) in w.path_elements.iter().enumerate() {
        let element = cs.bytes(element);
        let index = cs.bit((w.path_indices >> level) & 1 == 1);
        node = cs.merkle_level(&node, &element, index);
    }
    // The four signals the original squares: free bits, hashed into the digest and nothing else.
    let recipient = cs.bytes(&w.recipient);
    let relayer = cs.bytes(&w.relayer);
    let fee = cs.bytes(&w.fee);
    let refund = cs.bytes(&w.refund);
    let y = cs.keccak(&[&node[..], &nullifier_hash, &recipient, &relayer, &fee, &refund].concat());
    assert_eq!(cs.checks(), 0);
    let built = cs.finish(y, node);
    assert_eq!((built.permutations, built.hashes), (permutations(depth), hashes(depth)));
    built
}

/// A withdrawal with made-up values and a made-up path of `depth` levels ([`super::made_up_siblings`]).
pub fn sample(depth: usize, mut next: impl FnMut() -> u64) -> Withdrawal {
    let mut word = || -> Word { std::array::from_fn(|_| next() as u8) };
    let address = |w: Word| -> Word { std::array::from_fn(|i| if i < 12 { 0 } else { w[i] }) };
    Withdrawal {
        nullifier: word()[..31].try_into().unwrap(),
        secret: word()[..31].try_into().unwrap(),
        recipient: address(word()),
        relayer: address(word()),
        fee: super::word_of(u128::from_be_bytes(word()[..16].try_into().unwrap()) >> 70),
        refund: [0; 32],
        path_indices: u64::from_be_bytes(word()[..8].try_into().unwrap()) & ((1u64 << depth) - 1),
        path_elements: super::made_up_siblings(depth, next),
    }
}

#[cfg(test)]
mod tests {
    use super::super::trees::FixedTree;
    use super::*;
    use primitives::test_rng::Rng;

    const TEST_DEPTH: usize = 5;

    /// A real tree of `TEST_DEPTH` levels holding eleven deposits, and the withdrawal of the one at `index`.
    fn fixture(index: usize) -> (Withdrawal, Word) {
        let mut rng = Rng::new(0x70a0);
        let mut w = sample(TEST_DEPTH, || rng.next_u64());
        let mut leaves: Vec<Word> = (0..11).map(|_| std::array::from_fn(|_| rng.next_u64() as u8)).collect();
        leaves[index] = commitment(&w.nullifier, &w.secret);
        let tree = FixedTree::new(&leaves, TEST_DEPTH, h(&[b"tornado"]));
        w.path_elements = tree.path(index);
        w.path_indices = index as u64;
        (w, tree.root())
    }

    /// The statement a witness reaches is the one the contract computes from these public signals.
    fn accepts(w: &Withdrawal, public: &Public) -> bool {
        build(w).evaluate() == public.statement()
    }

    #[test]
    fn honest_withdrawals_reach_the_contract_statement() {
        for index in [0, 6, 10] {
            let (w, root) = fixture(index);
            let public = w.public();
            assert_eq!(public.root, root, "the path reaches the tree's root");
            assert!(accepts(&w, &public));
        }
    }

    #[test]
    fn a_wrong_merkle_path_is_rejected() {
        let (w, _) = fixture(6);
        let public = w.public();
        for level in [0, TEST_DEPTH - 1] {
            let mut bad = w.clone();
            bad.path_elements[level][0] ^= 1;
            assert_ne!(build(&bad).evaluate().root, public.root, "a wrong sibling at level {level}");
            assert!(!accepts(&bad, &public));
            let mut bad = w.clone();
            bad.path_indices ^= 1 << level;
            assert_ne!(build(&bad).evaluate().root, public.root, "a wrong side at level {level}");
        }
        // A deposit that is not in the tree: another secret.
        let mut bad = w.clone();
        bad.secret[3] ^= 0x10;
        assert_ne!(build(&bad).evaluate().root, public.root);
    }

    #[test]
    fn a_wrong_nullifier_is_rejected() {
        let (w, _) = fixture(6);
        let public = w.public();
        // The public nullifier hash is not the hash of the note's nullifier.
        let mut claimed = public.clone();
        claimed.nullifier_hash[31] ^= 1;
        assert!(!accepts(&w, &claimed));
        // Another nullifier in the witness: another commitment, so another root, and another hash.
        let mut bad = w.clone();
        bad.nullifier[0] ^= 1;
        let got = build(&bad).evaluate();
        assert_ne!(got.root, public.root);
        assert!(!accepts(&bad, &public));
        let mut reused = public.clone();
        reused.nullifier_hash = nullifier_hash(&bad.nullifier);
        assert!(!accepts(&bad, &reused));
    }

    /// The four signals the original squares: changing any of them in the calldata changes `y`.
    #[test]
    fn the_proof_is_bound_to_recipient_relayer_fee_and_refund() {
        let (w, _) = fixture(6);
        let public = w.public();
        for field in 0..4 {
            let mut claimed = public.clone();
            let word = [&mut claimed.recipient, &mut claimed.relayer, &mut claimed.fee, &mut claimed.refund];
            word.into_iter().nth(field).unwrap()[31] ^= 1;
            assert!(!accepts(&w, &claimed), "field {field}");
        }
    }

    #[test]
    fn counts() {
        let built = build(&Withdrawal::placeholder(DEPTH));
        assert_eq!((built.hashes, built.permutations), (23, 24));
        println!("Tornado Cash withdrawal, depth {DEPTH}: {} rows, 2^{}", built.rows(), built.log_rows());
    }
}
