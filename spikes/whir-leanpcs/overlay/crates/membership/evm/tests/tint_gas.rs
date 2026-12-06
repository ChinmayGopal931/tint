// Tint spike (not part of leanPCS). Modeled on `evm::quotient::tests::gas_report` (MIT OR Apache-2.0).
//! The leanPCS verifier contract, deployed for the Tint spend circuit (`quotient::tint`), verifying a real proof.
//!
//! `TINT_SHAPE=1,1,0,30 cargo test --release -p evm --test tint_gas -- --ignored --nocapture`

use evm_link::machine::{Chain, PcsFrame, frame_tx_gas};
use evm::quotient::{VERIFIED, calldata, contract, deploy, pcs_claims};
use primitives::test_rng::Rng;
use quotient::circuit::LOG_ROWS;
use quotient::opening::Commitment;
use quotient::protocol::{Index, prove_with_seed, verify};
use quotient::tint::{Shape, circuit, inputs, random_spend};
use revm::primitives::Address;

#[test]
#[ignore]
fn tint_gas_report() {
    let s = std::env::var("TINT_SHAPE").unwrap_or_else(|_| "1,1,0,30".into());
    let v: Vec<usize> = s.split(',').map(|x| x.trim().parse().unwrap()).collect();
    let shape = Shape { inputs: v[0], outputs: v[1], withdrawals: v[2], depth: v[3] };
    let circuit = circuit(shape);
    let index = Index::new(&circuit);
    let commitment = Commitment::of(index.commit());
    let mut rng = Rng::new(0x6A6);
    let spend = random_spend(shape, || rng.next_u64());
    let statement = spend.statement();
    let cells = circuit.cells(&inputs(&spend));
    let seed = std::array::from_fn(|_| rng.next_u64() as u8);
    let proof = prove_with_seed(&circuit, &index, &commitment, &statement, &cells, &seed).proof;

    let (commitments, claims) = verify(&commitment, &statement, &proof, LOG_ROWS).expect("a reduction");
    let block = PcsFrame::of(pcs_claims(&commitment, &commitments, &claims).iter().map(|c| c.encode()));
    let data = calldata(&statement, &proof).unwrap();
    let contract = contract(LOG_ROWS);
    let mut chain = Chain::default();
    let (address, _) = deploy(&mut chain, &contract, &commitment, Address::with_last_byte(0x0e));
    let address = address.expect("a deployment");
    let outcome = chain.call(address, &data, &block);
    assert_eq!(outcome.output, Some(VERIFIED.to_vec()), "the contract accepts the Tint proof");
    // A wrong statement (another digest) is refused.
    let mut wrong = statement;
    wrong.y[0] ^= 1;
    let bad = calldata(&wrong, &proof).unwrap();
    assert_ne!(chain.call(address, &bad, &block).output, Some(VERIFIED.to_vec()));

    let gas = block.tx_gas(&data, outcome.execution);
    let piop = frame_tx_gas(&data, outcome.execution, &[], 0);
    println!("shape     {shape:?}");
    println!("calldata  {} bytes; claims {}; frame {} bytes", data.len(), block.claims().len(), block.data().len());
    println!("execution {}", outcome.execution);
    println!("standard  {}  floor {}  total {}", gas.standard, gas.floor, gas.total);
    println!("PIOP      {}  (standard {}, floor {})", piop.total, piop.standard, piop.floor);
    println!(
        "BENCH tint calldata={} piop={} claims={} execution={} total={}",
        data.len(),
        piop.total,
        block.claims().len(),
        outcome.execution,
        gas.total
    );
}
