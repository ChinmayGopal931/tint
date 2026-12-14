// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0). Synthetic inputs only. Not audited.
//! The two kinds of Merkle tree the three protocols keep, computed outside any circuit with Keccak-256 as the node
//! hash: what the circuits' paths are tested against.

use super::{Word, h};

/// A binary tree of fixed depth whose empty leaves hold a zero value, as Tornado Cash's `MerkleTreeWithHistory`
/// and RAILGUN's `Commitments` keep it. Every level is built in full, so only small depths are practical.
pub struct FixedTree {
    levels: Vec<Vec<Word>>,
}

impl FixedTree {
    pub fn new(leaves: &[Word], depth: usize, zero: Word) -> Self {
        assert!(leaves.len() <= 1 << depth);
        let mut level = leaves.to_vec();
        level.resize(1 << depth, zero);
        let mut levels = vec![level];
        for _ in 0..depth {
            let next = levels.last().unwrap().chunks(2).map(|pair| h(&[&pair[0], &pair[1]])).collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn root(&self) -> Word {
        self.levels.last().unwrap()[0]
    }

    /// The siblings of leaf `index`, from the leaf up. Bit `i` of `index` says the node is the right child at level
    /// `i`.
    pub fn path(&self, index: usize) -> Vec<Word> {
        (0..self.levels.len() - 1).map(|level| self.levels[level][(index >> level) ^ 1]).collect()
    }
}

/// A lean incremental Merkle tree (`@zk-kit/lean-imt`, the `InternalLeanIMT` of Privacy Pools' `State.sol`): a node
/// with two children is their hash, a node with one child is that child, and the depth grows with the leaves.
pub struct LeanTree {
    levels: Vec<Vec<Word>>,
}

/// A lean tree's inclusion proof, as `generateProof` returns it: the levels where the node has no sibling are left
/// out, and `index` packs the remaining levels' directions.
pub struct LeanProof {
    pub siblings: Vec<Word>,
    pub index: u64,
}

impl LeanTree {
    pub fn new(leaves: &[Word]) -> Self {
        assert!(!leaves.is_empty());
        let mut levels = vec![leaves.to_vec()];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| if pair.len() == 2 { h(&[&pair[0], &pair[1]]) } else { pair[0] })
                .collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn root(&self) -> Word {
        self.levels.last().unwrap()[0]
    }

    /// The tree's current depth: `ceil(log2(leaves))`.
    pub fn depth(&self) -> usize {
        self.levels.len() - 1
    }

    pub fn proof(&self, mut index: usize) -> LeanProof {
        let mut proof = LeanProof { siblings: vec![], index: 0 };
        for level in &self.levels[..self.depth()] {
            if let Some(sibling) = level.get(index ^ 1) {
                proof.index |= ((index & 1) as u64) << proof.siblings.len();
                proof.siblings.push(*sibling);
            }
            index >>= 1;
        }
        proof
    }
}

/// The root a lean tree's circuit computes (`LeanIMTInclusionProof`): at each of the `siblings.len()` levels, the
/// hash of the node and its sibling in the order bit `i` of `index` gives, or the node itself where the sibling is
/// zero.
pub fn lean_root(leaf: &Word, index: u64, siblings: &[Word]) -> Word {
    siblings.iter().enumerate().fold(*leaf, |node, (level, sibling)| {
        if *sibling == [0; 32] {
            node
        } else if (index >> level) & 1 == 1 {
            h(&[sibling, &node])
        } else {
            h(&[&node, sibling])
        }
    })
}

/// The root of a fixed-depth path: bit `i` of `index` says the node is the right child at level `i`.
pub fn fixed_root(leaf: &Word, index: u64, siblings: &[Word]) -> Word {
    siblings.iter().enumerate().fold(*leaf, |node, (level, sibling)| {
        if (index >> level) & 1 == 1 { h(&[sibling, &node]) } else { h(&[&node, sibling]) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::test_rng::Rng;

    fn words(n: usize, seed: u64) -> Vec<Word> {
        let mut rng = Rng::new(seed);
        (0..n).map(|_| std::array::from_fn(|_| rng.next_u64() as u8)).collect()
    }

    #[test]
    fn fixed_tree_paths_reach_its_root() {
        let leaves = words(11, 1);
        let tree = FixedTree::new(&leaves, 5, [7; 32]);
        for (index, leaf) in leaves.iter().enumerate() {
            assert_eq!(fixed_root(leaf, index as u64, &tree.path(index)), tree.root());
        }
    }

    /// Every leaf of lean trees of 1 to 40 leaves: the proof with its missing levels left out, zero-padded as the
    /// circuit takes it, folds to the tree's root; and the depth is the one `InternalLeanIMT` keeps.
    #[test]
    fn lean_tree_proofs_reach_its_root() {
        for n in 1..=40usize {
            let leaves = words(n, n as u64);
            let tree = LeanTree::new(&leaves);
            assert_eq!(tree.depth(), n.next_power_of_two().ilog2() as usize);
            for (index, leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(index);
                let mut padded = proof.siblings.clone();
                padded.resize(8, [0; 32]);
                assert_eq!(lean_root(leaf, proof.index, &padded), tree.root(), "{n} leaves, leaf {index}");
            }
        }
        // Five leaves: the last one has no sibling at its first two levels, so its proof is one sibling long.
        let tree = LeanTree::new(&words(5, 99));
        assert_eq!((tree.depth(), tree.proof(4).siblings.len(), tree.proof(4).index), (3, 1, 1));
    }
}
