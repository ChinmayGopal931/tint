// Tint spike (not part of leanPCS): what a plain opening of the payment proof carries, by message type.
// Synthetic data only. Byte accounting as `opening_bytes` in spikes/whir-leanpcs/comparison/compare_payments.rs
// (leanPCS's upstream membership benchmark): 24 B a stream scalar, 32 B a sibling hash, 8 B a row word.
//
// Usage: zk_dissect [shape] [fixture]   (default 1,2,0,28 and 1)
use fiat_shamir::transcript::Proof as WhirProof;
use pcs::whir::config_for_rate;
use primitives::test_rng::Rng;
use quotient::circuit::RANDOM_ROWS;
use quotient::opening::Commitment;
use quotient::protocol::{Index, open, prove_with_seed, table_vars, verify, verify_openings};
use quotient::tint::{Part, Shape, circuit_of, inputs_of, random_spend};

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

/// The stream's scalars in order, labelled, from the opening's WHIR configuration (`pcs::whir::recursive_prover`,
/// `tensor_lane_rounds`, `after_lane_rounds`).
fn stream_labels(n: usize, npad: usize) -> Vec<&'static str> {
    let cfg = config_for_rate(n, 1).expect("a supported shape");
    let shapes = cfg.level_shapes(n);
    let mut l = Vec::new();
    let mut push = |label: &'static str, count: usize| l.extend(std::iter::repeat_n(label, count));
    push("claim_root", 2);
    // The lane rounds: one message (u_0, u_2) before each of the `initial_k` lane challenges.
    push("lane_round_before_fold", 2 * cfg.initial_k);
    // After the last lane challenge: the first round on the folded table.
    push("round_after_fold", 2);
    // A hiding commitment's folded padding (`TINT_ZK_MODE=hiding`), sent after the lane fold.
    push("folded_padding", npad);
    push("deeper_root", 2);
    for _ in 0..cfg.ood_samples[1] {
        push("deeper_ood_answer", 1);
        push("intro", 2);
    }
    push("grind_nonce", 1);
    push("intro", 2);
    let r = cfg.level_steps;
    for i in 0..r {
        push("round_after_fold", 2 * cfg.level_ks[i]);
        if i == r - 1 {
            push("final_polynomial", 1 << shapes.yr_log_n);
            push("grind_nonce", 1);
            push("intro", 2);
            push("round_after_fold", 2 * shapes.yr_log_n.saturating_sub(1));
        } else {
            push("deeper_root", 2);
            for _ in 0..cfg.ood_samples[i + 2] {
                push("deeper_ood_answer", 1);
                push("intro", 2);
            }
            push("grind_nonce", 1);
            push("intro", 2);
        }
    }
    l
}

fn dissect(name: &str, secret: bool, n: usize, npad: usize, p: &WhirProof) -> usize {
    let cfg = config_for_rate(n, 1).expect("a supported shape");
    let labels = stream_labels(n, npad);
    assert_eq!(labels.len(), p.stream.len(), "{name}: the stream's layout");
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for &label in &labels {
        match kinds.iter_mut().find(|(k, _)| *k == label) {
            Some((_, c)) => *c += 1,
            None => kinds.push((label, 1)),
        }
    }
    let mut total = 0;
    println!(
        "OPENING table={name} n={n} secret={secret} queries={:?} folds={:?}/{:?} ood_samples={:?} stream_scalars={}",
        cfg.queries,
        cfg.initial_k,
        cfg.level_ks,
        cfg.ood_samples,
        p.stream.len()
    );
    for (k, c) in &kinds {
        println!("STREAM table={name} kind={k} scalars={c} bytes={}", 24 * c);
        total += 24 * c;
    }
    for (level, m) in p.merkle.iter().enumerate() {
        let rows = m.leaf_data.len();
        let words: usize = m.leaf_data.iter().map(Vec::len).sum();
        let width = m.leaf_data.first().map_or(0, Vec::len);
        // Words at an index that is zero in every opened row (the table's all-zero lanes, at level 0).
        let zero_columns = (0..width)
            .filter(|&j| m.leaf_data.iter().all(|row| row[j].is_zero()))
            .count();
        if level == 0 && zero_columns > 0 {
            // A level-0 row is lane-descending (the codeword's lane `t` is block `63 - t`): print the lanes.
            let lanes: Vec<usize> = (0..width)
                .filter(|&j| m.leaf_data.iter().all(|row| row[j].is_zero()))
                .map(|j| width - 1 - j)
                .rev()
                .collect();
            println!("ZEROLANES table={name} lanes={lanes:?}");
        }
        let unit = if level == 0 { "K-word" } else { "E-element(3 K-words)" };
        println!(
            "MERKLE table={name} level={level} unique_rows={rows} words_per_row={width} unit={unit} row_words={words} row_bytes={} zero_columns_in_every_row={zero_columns} nonzero_row_bytes={} siblings={} sibling_bytes={}",
            8 * words,
            8 * (width - zero_columns) * rows,
            m.sibling_hashes.len(),
            32 * m.sibling_hashes.len()
        );
        total += 8 * words + 32 * m.sibling_hashes.len();
    }
    let reference = 24 * p.stream.len()
        + p.merkle
            .iter()
            .map(|m| 32 * m.sibling_hashes.len() + m.leaf_data.iter().map(|row| 8 * row.len()).sum::<usize>())
            .sum::<usize>();
    assert_eq!(total, reference, "the same accounting as opening_bytes");
    println!("TOTAL table={name} bytes={total}");
    total
}

fn main() {
    let mut args = std::env::args().skip(1);
    let shape_text = args.next().unwrap_or_else(|| "1,2,0,28".into());
    let fixture: u64 = args.next().map_or(1, |s| s.parse().unwrap());
    let shape = Shape::parse(&shape_text);
    let mut rng = Rng::new(fixture + 0x7777);
    let spend = random_spend(shape, || rng.next_u64());
    let circuit = circuit_of(shape, Part::Full);
    let index = Index::new(&circuit);
    let ic = index.commit();
    let commitment = Commitment::of(ic);
    let statement = spend.statement_of(Part::Full);
    let cells = circuit.cells(&inputs_of(&spend, Part::Full));
    let seed: [u8; 32] = std::array::from_fn(|_| rng.next_u64() as u8);
    let proof = prove_with_seed(&circuit, &index, &commitment, &statement, &cells, &seed);
    let opened = open(&proof.tables, &proof.claims, ic);
    let (comm, claims) = verify(&commitment, &statement, &proof.proof, circuit.log_rows).expect("the reduction");
    verify_openings(circuit.log_rows, &commitment, &comm, &claims, &opened).expect("all three openings");
    let [m, _, t] = table_vars(circuit.log_rows);
    let hiding = quotient::zk::hiding_enabled();
    println!("MODE fill={} hiding={hiding}", quotient::zk::fill_enabled());
    println!(
        "CASE shape={shape_text} rows={} log_rows={} reduction_stream_scalars={}",
        circuit.used_rows + RANDOM_ROWS,
        circuit.log_rows,
        proof.proof.stream.len()
    );
    let sizes = [
        dissect("W_witness", true, m, if hiding { quotient::zk::npad(m) } else { 0 }, &opened.0[0]),
        dissect("wiring", false, m, 0, &opened.0[1]),
        dissect("T_quotient", true, t, if hiding { quotient::zk::npad(t) } else { 0 }, &opened.0[2]),
    ];
    println!("SIZES witness={} wiring={} quotient={}", sizes[0], sizes[1], sizes[2]);
}
