// Tint spike: the reads-zero filler's own cost at the target size (T's kind-0 half, 8 n words, n = 2^24).
use primitives::field::F64;
use quotient::zk::fill_quotient_lanes;

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

fn main() {
    let n = 1usize << 24;
    let mut quotients = vec![F64::ZERO; 8 * n];
    for trial in 0..5 {
        let start = std::time::Instant::now();
        fill_quotient_lanes(&mut quotients, n, [trial as u8; 32]);
        println!("FILLTIME trial={trial} words={} seconds={:.4}", n, start.elapsed().as_secs_f64());
    }
}
