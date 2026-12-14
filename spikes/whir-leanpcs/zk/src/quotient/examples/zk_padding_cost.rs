// Tint spike (not part of leanPCS): the hiding commitment's own cost, isolated from the rest of the proof. Commit,
// open and verify one table shaped as the payment's `W` (64 dense lanes, n = 24) or `T` (n = 28, the 44 nonzero
// lanes of section D's filled layout among 56 kept), plain or padded (`pcs_claim::commit_padded`, `npad = nq0 + 2`).
// Synthetic data only.
//
// Usage: zk_padding_cost <W|T> <plain|padded> <trial>
use fiat_shamir::transcript::Proof as WhirProof;
use primitives::field::{F64, F192};
use primitives::test_rng::Rng;
use quotient::opening::{self, Claim, Codeword, Commitment};

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

fn opening_bytes(p: &WhirProof) -> usize {
    24 * p.stream.len()
        + p.merkle
            .iter()
            .map(|m| 32 * m.sibling_hashes.len() + m.leaf_data.iter().map(|row| 8 * row.len()).sum::<usize>())
            .sum::<usize>()
}

/// `T`'s all-zero lanes with the filler of section D (lanes 28 to 31 filled).
const T_ZERO: [usize; 20] = [25, 26, 27, 37, 38, 39, 45, 46, 47, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63];

fn main() {
    let mut args = std::env::args().skip(1);
    let table = args.next().expect("W or T");
    let mode = args.next().expect("plain or padded");
    let trial: u64 = args.next().expect("trial").parse().unwrap();
    let n = match table.as_str() {
        "W" => 24,
        "T" => 28,
        _ => panic!("W or T"),
    };
    let lane = 1usize << (n - 6);
    let mut rng = Rng::new(0x51DE ^ trial);
    let mut words = vec![F64::ZERO; 1 << n];
    for l in 0..64 {
        if table == "T" && T_ZERO.contains(&l) {
            continue;
        }
        for w in &mut words[l * lane..(l + 1) * lane] {
            *w = F64(rng.next_u64());
        }
    }
    let npad = quotient::zk::npad(n);
    let start = std::time::Instant::now();
    let committed = match mode.as_str() {
        "plain" => opening::commit(words, false),
        "padded" => opening::commit_padded(words, npad, &[trial as u8; 32]),
        _ => panic!("plain or padded"),
    };
    let commit_s = start.elapsed().as_secs_f64();
    let point: Vec<F192> = (0..n).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
    let claim = Claim { value: opening::evaluate(committed.words(), &point), point };
    let start = std::time::Instant::now();
    let proof = opening::open(&committed, &claim, Codeword::Free);
    let open_s = start.elapsed().as_secs_f64();
    let on = Commitment::of(&committed);
    let start = std::time::Instant::now();
    match mode.as_str() {
        "plain" => opening::verify(&on, &claim, &proof).expect("verifies"),
        _ => opening::verify_padded(&on, &claim, &proof, npad).expect("verifies"),
    }
    let verify_s = start.elapsed().as_secs_f64();
    println!(
        "PADCOST table={table} n={n} mode={mode} trial={trial} commit_s={commit_s:.4} open_s={open_s:.4} verify_s={verify_s:.4} bytes={} stream_scalars={} peak_rss={}",
        opening_bytes(&proof),
        proof.stream.len(),
        bench::peak_rss_bytes()
    );
}
