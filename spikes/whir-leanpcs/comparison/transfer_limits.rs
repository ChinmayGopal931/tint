// Count the same circuits without instantiating or proving their padded tables.
use quotient::circuit::{PUBLIC_WORDS, RANDOM_ROWS, WORD_BITS};
use quotient::tint::{Part, Shape, permutations, rows};

fn main() {
    println!("inputs,outputs,depth,permutations,rows");
    for (inputs, outputs) in [(1, 1), (1, 2), (2, 2)] {
        for depth in 1..=32 {
            let shape = Shape::parse(&format!("{inputs},{outputs},0,{depth}"));
            let total = rows(shape, Part::Full) + PUBLIC_WORDS * (WORD_BITS - 1) + RANDOM_ROWS;
            println!("{inputs},{outputs},{depth},{},{total}", permutations(shape));
        }
    }
}
