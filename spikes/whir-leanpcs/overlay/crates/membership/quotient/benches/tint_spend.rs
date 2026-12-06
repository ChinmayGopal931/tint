// Tint spike (not part of leanPCS). Modeled on leanPCS's `benches/membership.rs` (MIT OR Apache-2.0).
//! One Tint spend proof (`quotient::tint`), timed stage by stage, with its sizes and the prover's peak memory.
//!
//! `TINT_SHAPE=inputs,outputs,withdrawals,depth cargo bench -p quotient --bench tint_spend` (default `1,1,0,30`).

use std::time::Instant;

use fiat_shamir::transcript::Proof as WhirProof;
use primitives::test_rng::Rng;
use quotient::opening::Commitment;
use quotient::protocol::{Index, open, prove_with_seed, verify, verify_openings};
use quotient::tint::{Shape, circuit, inputs, permutations, random_spend};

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

pub fn shape_from_env() -> Shape {
    let s = std::env::var("TINT_SHAPE").unwrap_or_else(|_| "1,1,0,30".into());
    let v: Vec<usize> = s.split(',').map(|x| x.trim().parse().expect("TINT_SHAPE")).collect();
    Shape { inputs: v[0], outputs: v[1], withdrawals: v[2], depth: v[3] }
}

fn main() {
    let shape = shape_from_env();
    println!("shape                             : {shape:?}, {} Keccak-f permutations", permutations(shape));
    let mut rng = Rng::new(0x71A7);
    let time = |label: &str, start: Instant| {
        let secs = start.elapsed().as_secs_f64();
        println!("{label:<34}: {secs:>8.3} s");
        secs
    };
    let start = Instant::now();
    let circuit = circuit(shape);
    time("circuit", start);
    println!(
        "{:<34}: {} of {} ({:.1}%)",
        "rows used",
        circuit.used_rows,
        1usize << circuit.log_rows,
        100.0 * circuit.used_rows as f64 / (1usize << circuit.log_rows) as f64
    );
    let peak = || bench::peak_rss_bytes() as f64 / f64::powi(1024.0, 3);
    let start = Instant::now();
    let index = Index::new(&circuit);
    let index_committed = index.commit();
    let commitment = Commitment::of(index_committed);
    time("index (wiring table, committed)", start);

    let spend = random_spend(shape, || rng.next_u64());
    let statement = spend.statement();
    let seed: [u8; 32] = std::array::from_fn(|_| rng.next_u64() as u8);

    let start = Instant::now();
    let cells = circuit.cells(&inputs(&spend));
    let witness_secs = time("witness (cells)", start);
    let start = Instant::now();
    let proved = prove_with_seed(&circuit, &index, &commitment, &statement, &cells, &seed);
    let reduction_secs = time("reduction (commit two tables)", start);
    let start = Instant::now();
    let openings = open(&proved.tables, &proved.claims, index_committed);
    let opening_secs = time("openings (three WHIR)", start);
    println!(
        "{:<34}: {:>8.3} s",
        "prover total (witness .. openings)",
        witness_secs + reduction_secs + opening_secs
    );
    let (commitments, claims) = verify(&commitment, &statement, &proved.proof, circuit.log_rows).expect("accepts");
    assert_eq!(commitments, proved.commitments);
    verify_openings(circuit.log_rows, &commitment, &commitments, &claims, &openings).expect("openings hold");
    println!("verify (Rust, reduction + openings): ok");
    println!(
        "{:<34}: {} bytes (statement 64, two roots, {} field elements)",
        "calldata (proof)",
        64 + 2 * 32 + 24 * (proved.proof.stream.len() - 4),
        proved.proof.stream.len() - 4
    );
    let mut total = 0;
    for (name, proof) in ["witness", "wiring", "copy (on T)"].into_iter().zip(&openings.0) {
        total += opening_bytes(proof);
        println!("{:<34}: {:.1} KiB", format!("opening: {name}"), opening_bytes(proof) as f64 / 1024.0);
    }
    println!("{:<34}: {:.1} KiB (off-chain: the block's aggregator consumes it)", "openings total", total as f64 / 1024.0);
    println!("{:<34}: {:.2} GiB", "peak memory", peak());
}
