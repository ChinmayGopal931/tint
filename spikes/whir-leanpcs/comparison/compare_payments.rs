// Research harness adapted from leanEthereum/leanPCS 0539959 (MIT OR Apache-2.0),
// in particular membership/quotient/{src/circuit.rs,benches/membership.rs}, and
// the Tint circuit and gas tests in this repository. Synthetic examples only.
use evm::quotient::{VERIFIED, calldata, contract, deploy, pcs_claims};
use evm_link::machine::{Chain, PcsFrame};
use fiat_shamir::transcript::Proof as WhirProof;
use primitives::test_rng::Rng;
use quotient::circuit::{
    Builder, Circuit, PUBLIC_WORDS, RANDOM_ROWS, Src, WORD_BITS, anchor_cell, anchor_values, membership,
    membership_inputs, public_words,
};
use quotient::opening::Commitment;
use quotient::protocol::{Index, open, prove_with_seed, verify, verify_openings};
use quotient::statement::{DEPTH, Secret, Statement, Y_PAD, pair};
use quotient::tint::{Part, Shape, Spend, circuit_of, inputs_of, random_spend, rows};
use revm::primitives::Address;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: bench::Jemalloc = bench::Jemalloc;

type Instance = (Statement, Vec<bool>);

fn word(b: &mut Builder, bits: &mut Vec<bool>, bytes: &[u8; 32]) -> Vec<Src> {
    (0..256)
        .map(|i| {
            bits.push(bytes[i / 8] >> (i % 8) & 1 == 1);
            b.input()
        })
        .collect()
}

fn sample(rng: &mut Rng) -> [u8; 32] {
    std::array::from_fn(|_| rng.next_u64() as u8)
}

fn secret(rng: &mut Rng) -> Secret {
    Secret {
        x: sample(rng),
        siblings: std::array::from_fn(|_| sample(rng)),
        directions: rng.next_u64() as u32,
    }
}

// A fixed-value bearer note. Keep the baseline's nullifier-sized output,
// add a second private word to the leaf, and bind the payout context into y.
// The public record for this model would include the nullifier and context.
// No contract, token handling, signature, or production pool is involved.
fn withdrawal(s: &Secret, blinding: [u8; 32], context: [u8; 32]) -> (Circuit, Instance) {
    let mut b = Builder::new();
    let mut bits = Vec::new();
    let x = word(&mut b, &mut bits, &s.x);
    let pad = (0..256)
        .map(|i| if Y_PAD >> (i % 8) & 1 == 1 { Src::One } else { Src::Zero })
        .collect::<Vec<_>>();
    let nullifier = b.keccak256_64(&[x.clone(), pad].concat());
    let blind = word(&mut b, &mut bits, &blinding);
    let mut node = b.keccak256_64(&[x, blind].concat());
    let context_bits = word(&mut b, &mut bits, &context);
    let y = b.keccak256_64(&[nullifier, context_bits].concat());
    let mut root = pair(&s.x, &blinding);
    for (level, sibling) in s.siblings.iter().enumerate() {
        let left_sibling = s.directions >> level & 1 == 1;
        root = if left_sibling {
            pair(sibling, &root)
        } else {
            pair(&root, sibling)
        };
        let other = word(&mut b, &mut bits, sibling);
        let direction = b.input();
        bits.push(left_sibling);
        let keep = b.not(direction);
        let (mut left, mut right) = (Vec::new(), Vec::new());
        for (a, b_bit) in node.iter().zip(other) {
            let diff = b.xor(*a, b_bit);
            let l = b.chi(*a, keep, diff);
            left.push(l);
            right.push(b.xor(l, diff));
        }
        node = b.keccak256_64(&[left, right].concat());
    }
    let statement = Statement {
        y: pair(&pair(&s.x, &[Y_PAD; 32]), &context),
        root,
    };
    let needed = b.len() + PUBLIC_WORDS * (WORD_BITS - 1) + RANDOM_ROWS;
    (
        b.finish(needed.next_power_of_two().ilog2() as usize, &public_words(&y, &node)),
        (statement, bits),
    )
}

// Same accounting used by leanPCS's upstream membership benchmark.
// Counts payload components and deliberately excludes framing.
fn opening_bytes(p: &WhirProof) -> usize {
    24 * p.stream.len()
        + p.merkle
            .iter()
            .map(|m| 32 * m.sibling_hashes.len() + m.leaf_data.iter().map(|row| 8 * row.len()).sum::<usize>())
            .sum::<usize>()
}

fn measure(kind: &str, c: Circuit, instances: Vec<Instance>, rng: &mut Rng) {
    let setup = Instant::now();
    let index = Index::new(&c);
    let ic = index.commit();
    let commitment = Commitment::of(ic);
    let setup_ns = setup.elapsed().as_nanos();
    let mut chain = Chain::default();
    let (address, _) = deploy(
        &mut chain,
        &contract(c.log_rows),
        &commitment,
        Address::with_last_byte(14),
    );
    let address = address.expect("local verifier deployment");
    for (i, (st, bits)) in instances.into_iter().enumerate() {
        let seed = sample(rng);
        let start = Instant::now();
        let cells = c.cells(&bits);
        let witness_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let proof = prove_with_seed(&c, &index, &commitment, &st, &cells, &seed);
        let reduction_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let opened = open(&proof.tables, &proof.claims, ic);
        let opening_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let (comm, claims) = verify(&commitment, &st, &proof.proof, c.log_rows).expect("Rust reduction");
        assert_eq!(comm, proof.commitments);
        verify_openings(c.log_rows, &commitment, &comm, &claims, &opened).expect("all three Rust openings");
        let native_ns = start.elapsed().as_nanos();
        let anchors = anchor_values(&st.words());
        for (k, a) in anchors.iter().enumerate() {
            assert_eq!(cells[anchor_cell(k)], *a);
        }
        c.check_k(&cells).expect("gate and wiring consistency");
        let pcs: Vec<_> = pcs_claims(&commitment, &comm, &claims)
            .iter()
            .map(|p| p.encode())
            .collect();
        let frame = PcsFrame::of(pcs);
        let data = calldata(&st, &proof.proof).unwrap();
        let out = chain.call(address, &data, &frame);
        assert_eq!(out.output, Some(VERIFIED.to_vec()));
        let cost = frame.tx_gas(&data, out.execution);
        assert_eq!(frame.claims().len(), 3);
        let sizes: Vec<usize> = opened.0.iter().map(opening_bytes).collect();
        assert_eq!(sizes.len(), 3);
        println!(
            "RESULT part={kind} index={i} rows={} log={} setup_ns={} witness_ns={witness_ns} reduction_ns={reduction_ns} opening_ns={opening_ns} verify_ns={native_ns} witness_bytes={} wiring_bytes={} copy_bytes={} calldata={} frame_bytes={} claims={} execution={} old_model_gas={} peak_rss={}",
            c.used_rows + RANDOM_ROWS,
            c.log_rows,
            if i == 0 { setup_ns } else { 0 },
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
}

fn instance(s: &Spend, part: Part) -> Instance {
    (s.statement_of(part), inputs_of(s, part))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().expect("case");
    let seed: u64 = args.next().expect("fixture number").parse().unwrap();
    let mut rng = Rng::new(seed + 0x7777);
    assert_eq!(DEPTH, 32);
    match name.as_str() {
        "membership" => {
            let s = secret(&mut rng);
            measure(
                "membership",
                membership(),
                vec![(s.statement(), membership_inputs(&s))],
                &mut rng,
            );
        }
        "withdrawal" => {
            let s = secret(&mut rng);
            let (c, v) = withdrawal(&s, sample(&mut rng), sample(&mut rng));
            measure("withdrawal", c, vec![v], &mut rng);
        }
        "sizes" => {
            for (label, shape) in [
                ("full30", "1,1,0,30"),
                ("full31", "1,1,0,31"),
                ("full", "1,1,0,32"),
                ("change28", "1,2,0,28"),
                ("change29", "1,2,0,29"),
                ("change30", "1,2,0,30"),
                ("change31", "1,2,0,31"),
                ("change", "1,2,0,32"),
                ("one_mmr", "1,2,0,mmr"),
                ("two_merkle", "2,2,0,32"),
                ("two_mmr", "2,2,0,mmr"),
            ] {
                let s = Shape::parse(shape);
                let n = rows(s, Part::Full) + PUBLIC_WORDS * (WORD_BITS - 1) + RANDOM_ROWS;
                let action = random_spend(s, || rng.next_u64());
                println!(
                    "SIZE case={label} shape={shape} rows={n} digest_bytes={}",
                    action.digest_preimage(Part::Full).len()
                );
            }
        }
        _ => {
            let shape = Shape::parse(match name.as_str() {
                "full30" => "1,1,0,30",
                "full" => "1,1,0,32",
                "change" => "1,2,0,32",
                "change28" => "1,2,0,28",
                "change30" => "1,2,0,30",
                "one_mmr" => "1,2,0,mmr",
                "two_merkle" => "2,2,0,32",
                "two_mmr" => "2,2,0,mmr",
                _ => panic!("unknown case"),
            });
            let s = random_spend(shape, || rng.next_u64());
            assert_eq!(
                s.inputs.iter().map(|x| x.amount).sum::<u128>(),
                s.outputs.iter().map(|x| x.amount).sum::<u128>()
            );
            if shape.inputs == 1 {
                measure(
                    "full",
                    circuit_of(shape, Part::Full),
                    vec![instance(&s, Part::Full)],
                    &mut rng,
                );
            } else {
                // Check the public openings of the digests locally. A pool
                // would have to do this itself when accepting a split spend.
                let balance = s.digest_preimage(Part::Balance);
                let inputs = (0..shape.inputs)
                    .map(|k| {
                        let single = s.only_input(k);
                        let record = single.digest_preimage(Part::Input);
                        assert_eq!(&record[52..84], &balance[32 * k..32 * (k + 1)]);
                        assert_eq!(&record[84..], &balance[balance.len() - 33..]);
                        assert_eq!(single.statement_of(Part::Input).root, s.statement().root);
                        instance(&single, Part::Input)
                    })
                    .collect();
                measure("input", circuit_of(shape.input_part(), Part::Input), inputs, &mut rng);
                measure(
                    "balance",
                    circuit_of(shape.balance_part(), Part::Balance),
                    vec![instance(&s, Part::Balance)],
                    &mut rng,
                );
            }
        }
    }
}
