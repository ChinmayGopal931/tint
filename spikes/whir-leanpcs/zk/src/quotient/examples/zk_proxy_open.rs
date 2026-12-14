// Tint spike (not part of leanPCS): plain openings of random tables, as proxies for what a zero-knowledge payment
// proof would add. Synthetic data only. Byte accounting as `opening_bytes` in compare_payments.rs.
//
// Usage: zk_proxy_open <n> <nonzero lanes> <trials> [zero-last-coordinate]
//   n = 15, 20 at 64 lanes: a key commitment's extra opening (leanVM's October design puts its keys in 2^20 words);
//   n = 24 at 64 lanes against n = 25 at 36 lanes: the witness table W plain, and W with a random group outside the
//   claimed table (placement (i): W's 2^24 words in lanes 0 to 31 of a 2^25-word table, four random lanes after
//   them, the claim's last coordinate 0).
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

fn main() {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().expect("n").parse().unwrap();
    let lanes: usize = args.next().expect("nonzero lanes").parse().unwrap();
    let trials: usize = args.next().expect("trials").parse().unwrap();
    let last_zero = args.next().is_some_and(|a| a == "zero-last-coordinate");
    let lane = 1usize << (n - 6);
    let mut rng = Rng::new(0xC0FFEE ^ n as u64);
    for trial in 0..trials {
        let mut words = vec![F64::ZERO; 1 << n];
        for w in &mut words[..lanes * lane] {
            *w = F64(rng.next_u64());
        }
        let start = std::time::Instant::now();
        let committed = opening::commit(words, false);
        let commit_s = start.elapsed().as_secs_f64();
        let mut point: Vec<F192> = (0..n).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
        if last_zero {
            point[n - 1] = F192::ZERO;
        }
        let value = opening::evaluate(committed.words(), &point);
        let claim = Claim { point, value };
        let start = std::time::Instant::now();
        let proof = opening::open(&committed, &claim, Codeword::Free);
        let open_s = start.elapsed().as_secs_f64();
        let start = std::time::Instant::now();
        opening::verify(&Commitment::of(&committed), &claim, &proof).expect("the opening verifies");
        let verify_s = start.elapsed().as_secs_f64();
        println!(
            "PROXY n={n} nonzero_lanes={lanes} last_coordinate_zero={last_zero} trial={trial} commit_s={commit_s:.4} open_s={open_s:.4} verify_s={verify_s:.4} bytes={} stream_scalars={} peak_rss={}",
            opening_bytes(&proof),
            proof.stream.len(),
            bench::peak_rss_bytes()
        );
    }
}
