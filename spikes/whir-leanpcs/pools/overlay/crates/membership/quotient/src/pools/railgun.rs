// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0). Synthetic inputs only. Not audited.
//! RAILGUN's transfer: `Railgun-Privacy/circuits-v2` at `0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb`,
//! `src/library/joinsplit.circom` (`JoinSplit(nInputs, nOutputs, 16)`), `nullifier-check.circom` and
//! `merkle-proof-verifier.circom`.
//!
//! With `H` Keccak-256 and every value a 32-byte word:
//!
//! - `publicKey = H(spendingKey)`: this replaces the original's EdDSA signature check on BabyJubJub. The original
//!   proves that a signature by `publicKey` over the message hash verifies; this circuit proves that the prover
//!   knows the preimage of `publicKey`. `publicKey` is one word here, a curve point's two coordinates there;
//! - `masterPublicKey = H(publicKey | nullifyingKey)`, for `Poseidon(3)` of the point's coordinates and the key;
//! - for each input: `nullifier = H(nullifyingKey | leafIndex)`, `notePublicKey = H(masterPublicKey | random)`,
//!   `commitment = H(notePublicKey | token | value)`, and `depth` times `node = H(left | right)`, the node on the
//!   right where the bit of `leafIndex` is one;
//! - for each output: `commitment = H(notePublicKey | token | value)`, `value` below `2^120`;
//! - `sum of input values = sum of output values`, over the integers;
//! - `y = H(merkleRoot | boundParamsHash | nullifiers | commitmentsOut | flags[1])`: the original's message hash
//!   (`Poseidon(nInputs + nOutputs + 2)` over the same signals in the same order), which is also every public
//!   signal of the original in the verifier's order, and one flag byte.
//!
//! The flag byte carries two checks: every input's path after the first reaches the first one's root, and the
//! balance.

use super::trees::fixed_root;
use super::{Built, Cs, Word, h, le_bits, permutations_of, word_bits, word_of};
use crate::circuit::Src;
use crate::statement::Statement;

/// The depth of the deployed trees (`TREE_DEPTH` in `Commitments.sol`).
pub const DEPTH: usize = 16;

/// The bits of an output's value (`Num2Bits(120)`).
pub const VALUE_BITS: usize = 120;

#[derive(Clone, Debug)]
pub struct Input {
    pub random: Word,
    /// A word: the original does not range-check an input's value.
    pub value: Word,
    pub path_elements: Vec<Word>,
    /// Bit `i` set when the node is the right child at level `i`.
    pub leaf_index: u64,
}

#[derive(Clone, Debug)]
pub struct Output {
    /// The recipient's note public key.
    pub npk: Word,
    /// The circuit takes its low [`VALUE_BITS`] bits.
    pub value: u128,
}

/// What the prover knows, and the hash the proof is bound to.
#[derive(Clone, Debug)]
pub struct Transfer {
    pub token: Word,
    /// Replaces the original's `signature[3]`.
    pub spending_key: Word,
    pub nullifying_key: Word,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub bound_params_hash: Word,
}

/// The original's public signals, in its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub merkle_root: Word,
    pub bound_params_hash: Word,
    pub nullifiers: Vec<Word>,
    pub commitments_out: Vec<Word>,
}

pub fn public_key(spending_key: &Word) -> Word {
    h(&[spending_key])
}

pub fn master_public_key(public_key: &Word, nullifying_key: &Word) -> Word {
    h(&[public_key, nullifying_key])
}

pub fn note_public_key(master_public_key: &Word, random: &Word) -> Word {
    h(&[master_public_key, random])
}

pub fn commitment(npk: &Word, token: &Word, value: &Word) -> Word {
    h(&[npk, token, value])
}

pub fn nullifier(nullifying_key: &Word, leaf_index: u64) -> Word {
    h(&[nullifying_key, &word_of(leaf_index as u128)])
}

impl Public {
    /// What the contract hashes into `y`: the signals, then the flag byte as zero.
    pub fn digest_preimage(&self) -> Vec<u8> {
        let mut message = [self.merkle_root, self.bound_params_hash].concat();
        message.extend(self.nullifiers.concat());
        message.extend(self.commitments_out.concat());
        message.push(0);
        message
    }

    /// The statement the contract checks a proof against.
    pub fn statement(&self) -> Statement {
        Statement { y: h(&[&self.digest_preimage()]), root: self.merkle_root }
    }
}

impl Transfer {
    pub fn master_public_key(&self) -> Word {
        master_public_key(&public_key(&self.spending_key), &self.nullifying_key)
    }

    /// The commitment of input `k`: the leaf its path starts from.
    pub fn input_commitment(&self, k: usize) -> Word {
        let input = &self.inputs[k];
        commitment(&note_public_key(&self.master_public_key(), &input.random), &self.token, &input.value)
    }

    /// The public signals a prover sends with this transfer: the first input's root, the nullifiers of the inputs'
    /// positions and the commitments of the outputs as given, whether or not the transfer is valid.
    pub fn public(&self) -> Public {
        Public {
            merkle_root: fixed_root(
                &self.input_commitment(0),
                self.inputs[0].leaf_index,
                &self.inputs[0].path_elements,
            ),
            bound_params_hash: self.bound_params_hash,
            nullifiers: self.inputs.iter().map(|i| nullifier(&self.nullifying_key, i.leaf_index)).collect(),
            commitments_out: self.outputs.iter().map(|o| commitment(&o.npk, &self.token, &word_of(o.value))).collect(),
        }
    }

    /// A transfer of zeros of this shape: the circuit's shape does not depend on the values.
    pub fn placeholder(inputs: usize, outputs: usize, depth: usize) -> Self {
        let input = Input { random: [0; 32], value: [0; 32], path_elements: vec![[0; 32]; depth], leaf_index: 0 };
        Self {
            token: [0; 32],
            spending_key: [0; 32],
            nullifying_key: [0; 32],
            inputs: vec![input; inputs],
            outputs: vec![Output { npk: [0; 32], value: 0 }; outputs],
            bound_params_hash: [0; 32],
        }
    }
}

/// The Keccak-256 calls: the public key and the master public key; a nullifier, a note public key, a commitment and
/// `depth` levels an input; a commitment an output; the message hash.
pub const fn hashes(inputs: usize, outputs: usize, depth: usize) -> usize {
    2 + inputs * (3 + depth) + outputs + 1
}

/// The Keccak-f permutations: one a call, but the message hash's, which is longer than a block.
pub const fn permutations(inputs: usize, outputs: usize, depth: usize) -> usize {
    hashes(inputs, outputs, depth) - 1 + permutations_of(32 * (2 + inputs + outputs) + 1)
}

/// The transfer circuit of `t`'s shape, with `t` as its witness.
pub fn build(t: &Transfer) -> Built {
    let (inputs, outputs, depth) = (t.inputs.len(), t.outputs.len(), t.inputs[0].path_elements.len());
    assert!(inputs >= 1 && outputs >= 1 && t.inputs.iter().all(|i| i.path_elements.len() == depth));
    let mut cs = Cs::new(permutations(inputs, outputs, depth));
    let token = cs.bytes(&t.token);
    let spending_key = cs.bytes(&t.spending_key);
    let nullifying_key = cs.bytes(&t.nullifying_key);
    let bound_params_hash = cs.bytes(&t.bound_params_hash);

    // In place of EdDSAPoseidonVerifier: the prover knows the key behind the public key.
    let public_key = cs.keccak(&spending_key);
    // 4. The master public key.
    let mpk = cs.keccak(&[&public_key[..], &nullifying_key].concat());

    let mut merkle_root: Option<Vec<Src>> = None;
    let mut nullifiers = Vec::new();
    let mut sum_in: Vec<Src> = Vec::new();
    for input in &t.inputs {
        // Num2Bits(MerkleTreeDepth) of leavesIndices[i]: `depth` free bits.
        let index = cs.uint(input.leaf_index as u128, depth);
        // 3. NullifierCheck.
        nullifiers.push(cs.keccak(&[&nullifying_key[..], &word_bits(&index)].concat()));
        // 5. The note public key, the note commitment and its Merkle proof.
        let random = cs.bytes(&input.random);
        let value = cs.bytes(&input.value);
        let npk = cs.keccak(&[&mpk[..], &random].concat());
        let mut node = cs.keccak(&[&npk[..], &token, &value].concat());
        for (level, element) in input.path_elements.iter().enumerate() {
            let element = cs.bytes(element);
            node = cs.merkle_level(&node, &element, index[level]);
        }
        match &merkle_root {
            None => merkle_root = Some(node),
            Some(root) => cs.require_equal(root, &node),
        }
        let value = le_bits(&value);
        sum_in = if sum_in.is_empty() { value } else { cs.add(&sum_in, &value) };
    }

    let mut commitments_out = Vec::new();
    let mut sum_out: Vec<Src> = Vec::new();
    for output in &t.outputs {
        let npk = cs.bytes(&output.npk);
        // 6. Num2Bits(120) of valueOut[i]: 120 free bits.
        let value = cs.uint(output.value, VALUE_BITS);
        // 7. The output commitment.
        commitments_out.push(cs.keccak(&[&npk[..], &token, &word_bits(&value)].concat()));
        sum_out = if sum_out.is_empty() { value } else { cs.add(&sum_out, &value) };
    }
    // 8. The balance, over the integers: neither sum wraps.
    cs.require_equal(&sum_in, &sum_out);

    // 1. The message hash, which is the digest of the public signals.
    let merkle_root = merkle_root.expect("an input");
    let mut message = [&merkle_root[..], &bound_params_hash].concat();
    message.extend(nullifiers.concat());
    message.extend(commitments_out.concat());
    message.extend(cs.flag_byte());
    let y = cs.keccak(&message);
    let built = cs.finish(y, merkle_root);
    assert_eq!(
        (built.permutations, built.hashes),
        (permutations(inputs, outputs, depth), hashes(inputs, outputs, depth))
    );
    built
}

/// A balanced transfer with made-up values. Each input's path is made up ([`super::made_up_siblings`]), so with
/// more than one input the paths do not share a root: use [`with_tree`] to place the inputs in one tree.
pub fn sample(inputs: usize, outputs: usize, depth: usize, mut next: impl FnMut() -> u64) -> Transfer {
    let mut word = || -> Word { std::array::from_fn(|_| next() as u8) };
    let (token, spending_key, nullifying_key, bound_params_hash) = (word(), word(), word(), word());
    let token = std::array::from_fn(|i| if i < 12 { 0 } else { token[i] });
    let mut total = 0u128;
    let ins: Vec<Input> = (0..inputs)
        .map(|k| {
            let value = (u128::from_be_bytes(word()[..16].try_into().unwrap()) >> 30) + k as u128;
            total += value;
            let leaf_index = u64::from_be_bytes(word()[..8].try_into().unwrap()) & ((1u64 << depth) - 1);
            let path_elements = (0..depth).map(|_| word()).collect();
            Input { random: word(), value: word_of(value), path_elements, leaf_index }
        })
        .collect();
    let each = total / outputs as u128;
    let outs = (0..outputs)
        .map(|k| Output { npk: word(), value: if k == 0 { total - each * (outputs as u128 - 1) } else { each } })
        .collect();
    Transfer { token, spending_key, nullifying_key, inputs: ins, outputs: outs, bound_params_hash }
}

/// Give every input of `t` a path to one root: input `k` is leaf `k` of a subtree whose other leaves are `filler`
/// values, and the levels above that subtree use the first input's made-up siblings, the subtree on the left.
pub fn with_tree(mut t: Transfer, filler: Word) -> Transfer {
    let depth = t.inputs[0].path_elements.len();
    let low = t.inputs.len().next_power_of_two().ilog2() as usize;
    assert!(low <= depth);
    let leaves: Vec<Word> = (0..t.inputs.len()).map(|k| t.input_commitment(k)).collect();
    let tree = super::trees::FixedTree::new(&leaves, low, filler);
    let upper = t.inputs[0].path_elements[low..].to_vec();
    for (k, input) in t.inputs.iter_mut().enumerate() {
        input.leaf_index = k as u64;
        input.path_elements = [tree.path(k), upper.clone()].concat();
    }
    t
}

#[cfg(test)]
mod tests {
    use super::super::trees::FixedTree;
    use super::*;
    use primitives::test_rng::Rng;

    const TEST_DEPTH: usize = 4;

    /// A real tree of `TEST_DEPTH` levels holding thirteen notes, the transfer's inputs at leaves 9 and 2.
    fn fixture(inputs: usize, outputs: usize) -> (Transfer, Word) {
        let mut rng = Rng::new(0x6a11 + (inputs * 16 + outputs) as u64);
        let mut t = sample(inputs, outputs, TEST_DEPTH, || rng.next_u64());
        let mut leaves: Vec<Word> = (0..13).map(|_| std::array::from_fn(|_| rng.next_u64() as u8)).collect();
        let places = [9usize, 2];
        for k in 0..inputs {
            leaves[places[k]] = t.input_commitment(k);
        }
        let tree = FixedTree::new(&leaves, TEST_DEPTH, h(&[b"Railgun"]));
        for (k, input) in t.inputs.iter_mut().enumerate() {
            input.leaf_index = places[k] as u64;
            input.path_elements = tree.path(places[k]);
        }
        (t, tree.root())
    }

    /// The statement a witness reaches is the one the contract computes from these public signals.
    fn accepts(t: &Transfer, public: &Public) -> bool {
        build(t).evaluate() == public.statement()
    }

    #[test]
    fn honest_transfers_reach_the_contract_statement() {
        for (inputs, outputs) in [(1, 2), (2, 2), (1, 3), (2, 3), (1, 1)] {
            let (t, root) = fixture(inputs, outputs);
            let public = t.public();
            assert_eq!(public.merkle_root, root, "the first path reaches the tree's root");
            assert_eq!((public.nullifiers.len(), public.commitments_out.len()), (inputs, outputs));
            assert!(accepts(&t, &public), "{inputs} x {outputs}");
        }
    }

    #[test]
    fn a_wrong_merkle_path_is_rejected() {
        for (inputs, outputs) in [(1, 2), (2, 2)] {
            let (t, root) = fixture(inputs, outputs);
            // The first input's path defines the root: a wrong sibling gives a root the contract does not know.
            let mut bad = t.clone();
            bad.inputs[0].path_elements[1][5] ^= 1;
            assert_ne!(build(&bad).evaluate().root, root);
            // A note that is not in the tree: another random.
            let mut bad = t.clone();
            bad.inputs[0].random[0] ^= 1;
            assert_ne!(build(&bad).evaluate().root, root);
            // The right note at the wrong position: another root, and another nullifier.
            let mut bad = t.clone();
            bad.inputs[0].leaf_index ^= 1;
            assert_ne!(build(&bad).evaluate().root, root);
        }
        // A later input's path that misses the first one's root raises the flag: the root is the known one, and no
        // public signals the prover can send give the `y` the circuit reaches.
        let (t, root) = fixture(2, 2);
        let mut bad = t.clone();
        bad.inputs[1].path_elements[2][0] ^= 1;
        let got = build(&bad).evaluate();
        assert_eq!(got.root, root);
        assert_eq!(bad.public(), t.public());
        assert_ne!(got.y, bad.public().statement().y);
        let mut bad = t.clone();
        bad.inputs[1].random[7] ^= 1;
        assert!(!accepts(&bad, &bad.public()));
    }

    #[test]
    fn a_wrong_nullifier_is_rejected() {
        let (t, root) = fixture(2, 2);
        let public = t.public();
        // A public nullifier that is not the one of the note's position.
        for k in 0..2 {
            let mut claimed = public.clone();
            claimed.nullifiers[k] = nullifier(&t.nullifying_key, t.inputs[k].leaf_index ^ 1);
            assert!(!accepts(&t, &claimed), "input {k}");
        }
        // Another nullifying key gives fresh nullifiers, but another master public key, so the notes are not in the
        // tree.
        let mut bad = t.clone();
        bad.nullifying_key[0] ^= 1;
        assert_ne!(bad.public().nullifiers, public.nullifiers);
        assert_ne!(build(&bad).evaluate().root, root);
    }

    #[test]
    fn an_unbalanced_transfer_is_rejected() {
        for (inputs, outputs) in [(1, 2), (2, 3)] {
            let (t, root) = fixture(inputs, outputs);
            for delta in [1i128, -1, 1 << 100] {
                let mut bad = t.clone();
                bad.outputs[outputs - 1].value = (bad.outputs[outputs - 1].value as i128 + delta) as u128;
                // The prover sends the commitments of the outputs it wants: the root is known, the flag is raised.
                let got = build(&bad).evaluate();
                assert_eq!(got.root, root);
                assert_ne!(got.y, bad.public().statement().y, "{inputs} x {outputs}, {delta}");
            }
            // An input value the note does not hold, with outputs that balance it: the path reaches a root that
            // is not the tree's. With one input every check of the circuit passes for that root, and the
            // contract's list of known roots is what refuses it, as in the original. With two inputs the second
            // path no longer reaches the first one's root, and the flag is raised.
            let mut bad = t.clone();
            let held = u128::from_be_bytes(bad.inputs[0].value[16..].try_into().unwrap());
            bad.inputs[0].value = word_of(held + 5);
            bad.outputs[0].value += 5;
            assert_ne!(build(&bad).evaluate().root, root);
            assert_eq!(accepts(&bad, &bad.public()), inputs == 1);
        }
    }

    #[test]
    fn an_out_of_range_output_is_rejected() {
        let (t, _) = fixture(1, 2);
        // The output the prover wants to commit holds 2^120 more than the circuit can take: the circuit commits the
        // low 120 bits, which balance, so the commitment it hashes is not the one sent.
        let mut bad = t.clone();
        bad.outputs[0].value += 1 << VALUE_BITS;
        assert!(!accepts(&bad, &bad.public()));
        let mut low = bad.clone();
        low.outputs[0].value -= 1 << VALUE_BITS;
        assert_eq!(build(&bad).evaluate(), build(&low).evaluate());
        // An input word of 2^128 or more is above what two outputs in range can hold: the balance fails, whatever
        // root its path reaches.
        let mut bad = t.clone();
        bad.inputs[0].value[15] = 1;
        assert!(!accepts(&bad, &bad.public()));
    }

    #[test]
    fn the_spending_key_is_needed() {
        let (t, root) = fixture(1, 2);
        // Everything but the spending key (the nullifying key included): the notes are another owner's.
        let mut bad = t.clone();
        bad.spending_key[9] ^= 1;
        assert_ne!(build(&bad).evaluate().root, root);
        assert_eq!(bad.public().nullifiers, t.public().nullifiers);
        // Another token for the same notes.
        let mut bad = t.clone();
        bad.token[31] ^= 1;
        assert_ne!(build(&bad).evaluate().root, root);
    }

    #[test]
    fn the_proof_is_bound_to_the_public_signals() {
        let (t, _) = fixture(1, 2);
        let public = t.public();
        let mut claimed = public.clone();
        claimed.bound_params_hash[0] ^= 1;
        assert!(!accepts(&t, &claimed));
        let mut claimed = public.clone();
        claimed.commitments_out[1][0] ^= 1;
        assert!(!accepts(&t, &claimed));
        let mut claimed = public.clone();
        claimed.commitments_out.swap(0, 1);
        assert!(!accepts(&t, &claimed));
    }

    #[test]
    fn with_tree_gives_every_input_the_same_root() {
        let mut rng = Rng::new(0x6a12);
        let t = with_tree(sample(2, 3, 7, || rng.next_u64()), [3; 32]);
        let root = t.public().merkle_root;
        assert_eq!(fixed_root(&t.input_commitment(1), t.inputs[1].leaf_index, &t.inputs[1].path_elements), root);
        assert!(accepts(&t, &t.public()));
    }

    #[test]
    fn counts() {
        for (inputs, outputs, hashes, permutations) in [(1, 2, 24, 25), (2, 2, 43, 44), (1, 3, 25, 26), (2, 3, 44, 45)] {
            let built = build(&Transfer::placeholder(inputs, outputs, DEPTH));
            assert_eq!((built.hashes, built.permutations), (hashes, permutations));
            println!("RAILGUN {inputs} x {outputs}, depth {DEPTH}: {} rows, 2^{}", built.rows(), built.log_rows());
        }
    }
}
