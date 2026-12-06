// Tint spike (not part of leanPCS). Modeled on leanPCS's `benches/membership.rs` (MIT OR Apache-2.0).
//! Tint spend proofs (`quotient::tint`), timed stage by stage, with their sizes and the prover's peak memory.
//!
//! `TINT_SHAPE=inputs,outputs,withdrawals,depth|mmr cargo bench -p quotient --bench tint_spend` (default `1,1,0,30`).
//! `TINT_PART=split` proves the spend as one proof per input and a balance proof, one after another.

use std::time::Instant;

use fiat_shamir::transcript::Proof as WhirProof;
use primitives::test_rng::Rng;
use quotient::circuit::Circuit;
use quotient::opening::Commitment;
use quotient::protocol::{Index, open, prove_with_seed, verify, verify_openings};
use quotient::tint::{Part, Shape, Spend, circuit_of, inputs_of, permutations, random_spend};

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

fn opening_bytes(proof: &WhirProof) -> usize {
    24 * proof.stream.len()
        + proof
            .merkle
            .iter()
            .map(|m| 32 * m.sibling_hashes.len() + m.leaf_data.iter().map(|row| 8 * row.len()).sum::<usize>())
            .sum::<usize>()
}

fn peak() -> f64 {
    bench::peak_rss_bytes() as f64 / f64::powi(1024.0, 3)
}

fn time(label: &str, start: Instant) -> f64 {
    let secs = start.elapsed().as_secs_f64();
    println!("{label:<34}: {secs:>8.3} s");
    secs
}

/// What proving a batch of spends against one circuit cost.
#[derive(Default)]
struct Cost {
    prover_secs: f64,
    calldata: usize,
    openings: usize,
}

/// Commits `circuit`'s index once, then proves each of `spends` (with its part), verifies it in Rust, and reports.
fn prove_all(name: &str, circuit: &Circuit, spends: &[(Spend, Part)], rng: &mut Rng) -> Cost {
    println!("== {name}");
    println!(
        "{:<34}: {} of {} (2^{}, {:.1}%)",
        "rows used",
        circuit.used_rows,
        1usize << circuit.log_rows,
        circuit.log_rows,
        100.0 * circuit.used_rows as f64 / (1usize << circuit.log_rows) as f64
    );
    let start = Instant::now();
    let index = Index::new(circuit);
    let index_committed = index.commit();
    let commitment = Commitment::of(index_committed);
    time("index (wiring table, committed)", start);
    let mut cost = Cost::default();
    for (spend, part) in spends {
        let statement = spend.statement_of(*part);
        let seed: [u8; 32] = std::array::from_fn(|_| rng.next_u64() as u8);
        let start = Instant::now();
        let cells = circuit.cells(&inputs_of(spend, *part));
        let witness_secs = time("witness (cells)", start);
        let start = Instant::now();
        let proved = prove_with_seed(circuit, &index, &commitment, &statement, &cells, &seed);
        let reduction_secs = time("reduction (commit two tables)", start);
        let start = Instant::now();
        let openings = open(&proved.tables, &proved.claims, index_committed);
        let opening_secs = time("openings (three WHIR)", start);
        let secs = witness_secs + reduction_secs + opening_secs;
        println!("{:<34}: {secs:>8.3} s", "prover total (witness .. openings)");
        let (commitments, claims) =
            verify(&commitment, &statement, &proved.proof, circuit.log_rows).expect("accepts");
        assert_eq!(commitments, proved.commitments);
        verify_openings(circuit.log_rows, &commitment, &commitments, &claims, &openings).expect("openings hold");
        println!("verify (Rust, reduction + openings): ok");
        let calldata = 64 + 2 * 32 + 24 * (proved.proof.stream.len() - 4);
        println!(
            "{:<34}: {calldata} bytes (statement 64, two roots, {} field elements)",
            "calldata (proof)",
            proved.proof.stream.len() - 4
        );
        let mut total = 0;
        for (name, proof) in ["witness", "wiring", "copy (on T)"].into_iter().zip(&openings.0) {
            total += opening_bytes(proof);
            println!("{:<34}: {:.1} KiB", format!("opening: {name}"), opening_bytes(proof) as f64 / 1024.0);
        }
        println!("{:<34}: {:.1} KiB (off-chain: the block's aggregator consumes it)", "openings total", total as f64 / 1024.0);
        cost.prover_secs += secs;
        cost.calldata += calldata;
        cost.openings += total;
    }
    cost
}

fn main() {
    let shape = Shape::from_env();
    let split = std::env::var("TINT_PART").is_ok_and(|p| p == "split");
    let mut rng = Rng::new(0x71A7);
    let start = Instant::now();
    let spend = random_spend(shape, || rng.next_u64());
    time("spend (native, accumulator built)", start);
    if !split {
        println!("shape                             : {shape:?}, {} Keccak-f permutations", permutations(shape));
        let start = Instant::now();
        let circuit = circuit_of(shape, Part::Full);
        time("circuit", start);
        prove_all("one proof", &circuit, &[(spend, Part::Full)], &mut rng);
    } else {
        println!("shape                             : {shape:?}, split into {} input proofs and a balance proof", shape.inputs);
        let start = Instant::now();
        let input_circuit = circuit_of(shape.input_part(), Part::Input);
        let balance_circuit = circuit_of(shape.balance_part(), Part::Balance);
        time("circuits (input, balance)", start);
        let inputs: Vec<(Spend, Part)> = (0..shape.inputs).map(|k| (spend.only_input(k), Part::Input)).collect();
        let a = prove_all("input proofs", &input_circuit, &inputs, &mut rng);
        let b = prove_all("balance proof", &balance_circuit, &[(spend, Part::Balance)], &mut rng);
        println!("== split total");
        println!("{:<34}: {:>8.3} s", "prover total (all proofs)", a.prover_secs + b.prover_secs);
        println!("{:<34}: {} bytes", "calldata (all proofs)", a.calldata + b.calldata);
        println!("{:<34}: {:.1} KiB", "openings total (all proofs)", (a.openings + b.openings) as f64 / 1024.0);
    }
    println!("{:<34}: {:.2} GiB", "peak memory", peak());
}
