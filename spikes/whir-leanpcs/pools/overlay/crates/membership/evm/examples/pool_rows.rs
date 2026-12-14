// Research code layered on leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0).
//! Count the rows of the three rebuilt circuits at every depth, without proving: the gates are built and counted.
//! Prints CSV. A row count includes the 504 rows that pack the public words and the 16 random rows.
use quotient::pools::{privacy_pools, railgun, tornado};

fn line(circuit: &str, inputs: usize, outputs: usize, depth: usize, asp_depth: usize, built: quotient::pools::Built) {
    println!(
        "{circuit},{inputs},{outputs},{depth},{asp_depth},{},{},{},{}",
        built.hashes,
        built.permutations,
        built.rows(),
        built.log_rows()
    );
}

fn main() {
    println!("circuit,inputs,outputs,depth,asp_depth,hashes,permutations,rows,log_rows");
    for depth in 1..=40 {
        line("tornado", 1, 0, depth, 0, tornado::build(&tornado::Withdrawal::placeholder(depth)));
    }
    for (inputs, outputs) in [(1, 2), (2, 2), (1, 3), (2, 3)] {
        for depth in 1..=32 {
            line("railgun", inputs, outputs, depth, 0, railgun::build(&railgun::Transfer::placeholder(inputs, outputs, depth)));
        }
    }
    for state in 1..=32 {
        for asp in 1..=32 {
            line("privacy-pools", 1, 1, state, asp, privacy_pools::build(&privacy_pools::Withdrawal::placeholder(state, asp)));
        }
    }
    // The Privacy Pools circuit with the hash the original computes and discards, at the deployed depths.
    let w = privacy_pools::Withdrawal::placeholder(privacy_pools::MAX_DEPTH, privacy_pools::MAX_DEPTH);
    line("privacy-pools-with-unused-hash", 1, 1, 32, 32, privacy_pools::build_with(&w, true));
}
