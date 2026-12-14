// Research harness adapted from `compare_payments.rs` beside it, itself adapted from leanEthereum/leanPCS 0539959
// (MIT OR Apache-2.0), membership/quotient/{src/circuit.rs,benches/membership.rs}. Synthetic examples only.
//! Prove one of the three rebuilt circuits, verify the proof in Rust and check its reduction in the modified EVM.
//!
//! ```text
//! pool_proofs tornado <depth> <fixture>
//! pool_proofs railgun <inputs> <outputs> <depth> <fixture>
//! pool_proofs privacy-pools <state depth> <association-set depth> <fixture>
//! pool_proofs reject <fixture>
//! ```
//!
//! The first three print one `RESULT` line after every check has passed. `reject` proves bad witnesses of small
//! circuits and prints one `REJECT` line for each after Rust has found the proof data not to prove the contract's
//! statement and the contract has reverted.
use evm::quotient::{VERIFIED, calldata, contract, deploy, pcs_claims};
use evm_link::machine::{Chain, PcsFrame};
use fiat_shamir::transcript::Proof as WhirProof;
use primitives::test_rng::Rng;
use quotient::circuit::{Circuit, RANDOM_ROWS, Src, anchor_cell, anchor_values, read};
use quotient::opening::Commitment;
use quotient::pools::{Built, privacy_pools, railgun, tornado};
use quotient::protocol::{Index, open, prove_with_seed, verify, verify_openings};
use quotient::statement::Statement;
use revm::primitives::Address;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

fn sample(rng: &mut Rng) -> [u8; 32] {
    std::array::from_fn(|_| rng.next_u64() as u8)
}

// The accounting of leanPCS's own membership benchmark: 24 bytes a transcript field element, 32 a sibling hash,
// 8 a word of an opened row. Framing is not counted.
fn opening_bytes(p: &WhirProof) -> usize {
    24 * p.stream.len()
        + p.merkle
            .iter()
            .map(|m| 32 * m.sibling_hashes.len() + m.leaf_data.iter().map(|row| 8 * row.len()).sum::<usize>())
            .sum::<usize>()
}

struct Deployed {
    circuit: Circuit,
    index: Index,
    commitment: Commitment,
    chain: Chain,
    address: Address,
    setup_ns: u128,
}

fn deploy_for(circuit: Circuit) -> Deployed {
    let start = Instant::now();
    let index = Index::new(&circuit);
    let commitment = Commitment::of(index.commit());
    let setup_ns = start.elapsed().as_nanos();
    let mut chain = Chain::default();
    let (address, _) = deploy(&mut chain, &contract(circuit.log_rows), &commitment, Address::with_last_byte(14));
    Deployed { circuit, index, commitment, chain, address: address.expect("local verifier deployment"), setup_ns }
}

// Prove `built` for the statement the contract computes from the public signals, check everything, print the line.
fn measure(name: &str, shape: &str, digest_bytes: usize, built: Built, statement: Statement, build_ns: u128, rng: &mut Rng) {
    let (hashes, permutations, rows) = (built.hashes, built.permutations, built.rows());
    let (circuit, inputs) = built.circuit();
    assert_eq!(rows, circuit.used_rows + RANDOM_ROWS);
    let d = deploy_for(circuit);
    let c = &d.circuit;
    let seed = sample(rng);

    let start = Instant::now();
    let cells = c.cells(&inputs);
    let witness_ns = start.elapsed().as_nanos();
    // The witness fills the circuit, and the cells the verifier pins hold the contract's statement.
    c.check_k(&cells).expect("gate and wiring consistency");
    for (k, word) in anchor_values(&statement.words()).iter().enumerate() {
        assert_eq!(cells[anchor_cell(k)], *word, "public word {k}");
    }

    let start = Instant::now();
    let proof = prove_with_seed(c, &d.index, &d.commitment, &statement, &cells, &seed);
    let reduction_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let opened = open(&proof.tables, &proof.claims, d.index.commit());
    let opening_ns = start.elapsed().as_nanos();

    let start = Instant::now();
    let (commitments, claims) = verify(&d.commitment, &statement, &proof.proof, c.log_rows).expect("Rust reduction");
    let verify_reduction_ns = start.elapsed().as_nanos();
    assert_eq!(commitments, proof.commitments);
    let start = Instant::now();
    verify_openings(c.log_rows, &d.commitment, &commitments, &claims, &opened).expect("all three Rust openings");
    let verify_openings_ns = start.elapsed().as_nanos();

    let pcs: Vec<_> = pcs_claims(&d.commitment, &commitments, &claims).iter().map(|p| p.encode()).collect();
    let frame = PcsFrame::of(pcs);
    let data = calldata(&statement, &proof.proof).unwrap();
    let out = d.chain.call(d.address, &data, &frame);
    assert_eq!(out.output, Some(VERIFIED.to_vec()));
    assert_eq!(frame.claims().len(), 3);
    let cost = frame.tx_gas(&data, out.execution);
    let sizes: Vec<usize> = opened.0.iter().map(opening_bytes).collect();
    assert_eq!(sizes.len(), 3);
    println!(
        "RESULT circuit={name} shape={shape} hashes={hashes} permutations={permutations} rows={rows} log={} \
         digest_bytes={digest_bytes} build_ns={build_ns} setup_ns={} witness_ns={witness_ns} \
         reduction_ns={reduction_ns} opening_ns={opening_ns} verify_reduction_ns={verify_reduction_ns} \
         verify_openings_ns={verify_openings_ns} witness_bytes={} wiring_bytes={} copy_bytes={} calldata={} \
         frame_bytes={} claims={} execution={} draft_model_gas={} peak_rss={}",
        c.log_rows,
        d.setup_ns,
        sizes[0],
        sizes[1],
        sizes[2],
        data.len(),
        frame.data().len(),
        frame.claims().len(),
        out.execution,
        cost.total,
        bench::peak_rss_bytes()
    );
}

// A bad witness fills the circuit, so the prover can prove the statement that witness reaches. That statement is
// not the one the contract computes from the public signals. For the contract's statement the reduction derives
// three other claims, which the proof data does not prove, and the contract reverts because the claims the
// transaction declares are not the ones it derives.
fn reject(name: &str, case: &str, built: Built, contract_statement: Statement, rng: &mut Rng) {
    let (y_wires, root_wires) = (built.y.clone(), built.root.clone());
    let (circuit, inputs) = built.circuit();
    let bits = circuit.outputs(&inputs);
    let bytes = |wires: &[Src]| -> [u8; 32] {
        std::array::from_fn(|j| (0..8).fold(0u8, |acc, k| acc | (read(&bits, wires[8 * j + k]) << k)))
    };
    let own = Statement { y: bytes(&y_wires), root: bytes(&root_wires) };
    assert_ne!(own, contract_statement, "{name} {case}: the bad witness reaches the contract's statement");
    let d = deploy_for(circuit);
    let c = &d.circuit;
    let cells = c.cells(&inputs);
    c.check_k(&cells).expect("a bad witness still fills the circuit");
    let proof = prove_with_seed(c, &d.index, &d.commitment, &own, &cells, &sample(rng));
    let encoded = |commitments, claims| -> Vec<Vec<u8>> {
        pcs_claims(&d.commitment, commitments, claims).iter().map(|p| p.encode()).collect()
    };
    // The proof is a good one of the statement the witness reaches.
    let (commitments, claims) = verify(&d.commitment, &own, &proof.proof, c.log_rows).expect("its own statement");
    let opened = open(&proof.tables, &proof.claims, d.index.commit());
    verify_openings(c.log_rows, &d.commitment, &commitments, &claims, &opened).expect("its own openings");
    let proven = encoded(&commitments, &claims);
    let accepted = d.chain.call(d.address, &calldata(&own, &proof.proof).unwrap(), &PcsFrame::of(proven.clone()));
    assert_eq!(accepted.output, Some(VERIFIED.to_vec()));

    // The contract's statement, in Rust: the reduction fails, or derives claims the proof data does not prove.
    let data = calldata(&contract_statement, &proof.proof).unwrap();
    let (rust, derived) = match verify(&d.commitment, &contract_statement, &proof.proof, c.log_rows) {
        Err(_) => ("reduction-refused", None),
        Ok((commitments, claims)) => {
            verify_openings(c.log_rows, &d.commitment, &commitments, &claims, &opened)
                .expect_err("openings of other claims");
            let derived = encoded(&commitments, &claims);
            assert_ne!(derived, proven);
            ("derives-claims-the-proof-data-does-not-prove", Some(derived))
        }
    };
    // The contract's statement, in the EVM, with the claims the proof data proves declared: it reverts.
    let refused = d.chain.call(d.address, &data, &PcsFrame::of(proven));
    assert_eq!(refused.output, None, "{name} {case}: the contract accepted");
    // With the claims it derives declared instead, the contract returns: it does not check proof data, and those
    // are the claims Rust has just found unproven. Declaring a claim is not proving it.
    let unproven = match derived {
        Some(derived) => {
            let out = d.chain.call(d.address, &data, &PcsFrame::of(derived));
            assert_eq!(out.output, Some(VERIFIED.to_vec()));
            "returns-true-for-unproven-claims"
        }
        None => "not-applicable",
    };
    println!(
        "REJECT circuit={name} case={case} rows={} log={} y_differs={} root_differs={} rust={rust} \
         evm_declaring_proven_claims=reverted evm_declaring_derived_claims={unproven}",
        c.used_rows + RANDOM_ROWS,
        c.log_rows,
        own.y != contract_statement.y,
        own.root != contract_statement.root
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize| -> usize { args.get(i).expect("argument").parse().expect("a number") };
    let seed = |i: usize| Rng::new(number(i) as u64 + 0x7777);
    match args.first().map(String::as_str) {
        Some("tornado") => {
            let (depth, mut rng) = (number(1), seed(2));
            let start = Instant::now();
            let w = tornado::sample(depth, || rng.next_u64());
            let public = w.public();
            let built = tornado::build(&w);
            let build_ns = start.elapsed().as_nanos();
            measure("tornado", &depth.to_string(), public.digest_preimage().len(), built, public.statement(), build_ns, &mut rng);
        }
        Some("railgun") => {
            let (inputs, outputs, depth, mut rng) = (number(1), number(2), number(3), seed(4));
            let start = Instant::now();
            let t = railgun::with_tree(railgun::sample(inputs, outputs, depth, || rng.next_u64()), [0x5a; 32]);
            let public = t.public();
            let built = railgun::build(&t);
            let build_ns = start.elapsed().as_nanos();
            let shape = format!("{inputs}x{outputs},{depth}");
            measure("railgun", &shape, public.digest_preimage().len(), built, public.statement(), build_ns, &mut rng);
        }
        Some("privacy-pools") => {
            let (state, asp, mut rng) = (number(1), number(2), seed(3));
            let start = Instant::now();
            let w = privacy_pools::sample(state, asp, || rng.next_u64());
            let public = w.public();
            let built = privacy_pools::build(&w);
            let build_ns = start.elapsed().as_nanos();
            let shape = format!("{state},{asp}");
            measure("privacy-pools", &shape, public.digest_preimage().len(), built, public.statement(), build_ns, &mut rng);
        }
        Some("reject") => {
            let mut rng = seed(1);
            // Tornado Cash, depth 2.
            let w = tornado::sample(2, || rng.next_u64());
            let mut bad = w.clone();
            bad.path_elements[1][0] ^= 1;
            reject("tornado", "wrong-merkle-path", tornado::build(&bad), w.public().statement(), &mut rng);
            let mut claimed = w.public();
            claimed.nullifier_hash[0] ^= 1;
            reject("tornado", "wrong-nullifier", tornado::build(&w), claimed.statement(), &mut rng);
            let mut claimed = w.public();
            claimed.recipient[31] ^= 1;
            reject("tornado", "other-recipient", tornado::build(&w), claimed.statement(), &mut rng);

            // RAILGUN, two inputs and two outputs, depth 2.
            let t = railgun::with_tree(railgun::sample(2, 2, 2, || rng.next_u64()), [0x5a; 32]);
            let mut bad = t.clone();
            bad.inputs[1].path_elements[1][0] ^= 1;
            reject("railgun", "wrong-merkle-path", railgun::build(&bad), t.public().statement(), &mut rng);
            let mut claimed = t.public();
            claimed.nullifiers[0] = railgun::nullifier(&t.nullifying_key, t.inputs[0].leaf_index ^ 1);
            reject("railgun", "wrong-nullifier", railgun::build(&t), claimed.statement(), &mut rng);
            let mut bad = t.clone();
            bad.outputs[1].value += 1;
            reject("railgun", "unbalanced", railgun::build(&bad), bad.public().statement(), &mut rng);
            let mut bad = t.clone();
            bad.outputs[0].value += 1 << railgun::VALUE_BITS;
            reject("railgun", "out-of-range-output", railgun::build(&bad), bad.public().statement(), &mut rng);
            let mut bad = t.clone();
            bad.spending_key[0] ^= 1;
            reject("railgun", "wrong-spending-key", railgun::build(&bad), t.public().statement(), &mut rng);

            // Privacy Pools, both trees of depth 2.
            let w = privacy_pools::sample(2, 2, || rng.next_u64());
            let mut bad = w.clone();
            bad.state.siblings[0][0] ^= 2;
            reject("privacy-pools", "wrong-state-path", privacy_pools::build(&bad), w.public().statement(), &mut rng);
            let mut bad = w.clone();
            bad.asp.siblings[1][0] ^= 2;
            reject("privacy-pools", "wrong-association-path", privacy_pools::build(&bad), w.public().statement(), &mut rng);
            let mut claimed = w.public();
            claimed.existing_nullifier_hash[0] ^= 1;
            reject("privacy-pools", "wrong-nullifier", privacy_pools::build(&w), claimed.statement(), &mut rng);
            let mut bad = w.clone();
            bad.withdrawn_value = w.existing_value + 1;
            reject("privacy-pools", "withdraws-more-than-held", privacy_pools::build(&bad), bad.public().statement(), &mut rng);
            let mut bad = w.clone();
            bad.new_nullifier = bad.existing_nullifier;
            reject("privacy-pools", "reused-nullifier", privacy_pools::build(&bad), bad.public().statement(), &mut rng);
            let mut bad = w.clone();
            bad.state.declared_depth = 3;
            reject("privacy-pools", "depth-above-maximum", privacy_pools::build(&bad), bad.public().statement(), &mut rng);
        }
        _ => panic!("tornado <depth> <fixture> | railgun <inputs> <outputs> <depth> <fixture> | privacy-pools <state depth> <association-set depth> <fixture> | reject <fixture>"),
    }
}
