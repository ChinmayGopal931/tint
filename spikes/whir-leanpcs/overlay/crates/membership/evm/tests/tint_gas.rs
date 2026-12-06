// Tint spike (not part of leanPCS). Modeled on `evm::quotient::tests::gas_report` (MIT OR Apache-2.0).
//! The leanPCS verifier contract, deployed for the Tint spend circuits (`quotient::tint`), verifying real proofs.
//!
//! `TINT_SHAPE=1,1,0,30 cargo test --release -p evm --test tint_gas -- --ignored --nocapture`
//! `TINT_PART=split` verifies one proof per input and a balance proof, each in its own contract call, and prices them
//! as one frame transaction: their calldata and PCS claims together, their executions summed.

use evm::quotient::{VERIFIED, calldata, contract, deploy, pcs_claims};
use evm_link::machine::{Chain, PcsFrame, frame_tx_gas};
use primitives::test_rng::Rng;
use quotient::circuit::Circuit;
use quotient::opening::Commitment;
use quotient::protocol::{Index, prove_with_seed, verify};
use quotient::tint::{Part, Shape, Spend, circuit_of, inputs_of, random_spend};
use revm::primitives::Address;

/// One verified proof: its calldata, its claims (encoded) and the contract's execution gas.
struct Verified {
    data: Vec<u8>,
    claims: Vec<Vec<u8>>,
    execution: u64,
}

/// Deploys `circuit`'s verifier and verifies a fresh proof of each of `spends` with it; a wrong `y` must fail.
fn verify_all(circuit: &Circuit, spends: &[(Spend, Part)], rng: &mut Rng) -> Vec<Verified> {
    let index = Index::new(circuit);
    let commitment = Commitment::of(index.commit());
    let contract = contract(circuit.log_rows);
    let mut chain = Chain::default();
    let (address, _) = deploy(&mut chain, &contract, &commitment, Address::with_last_byte(0x0e));
    let address = address.expect("a deployment");
    let mut out = vec![];
    for (spend, part) in spends {
        let statement = spend.statement_of(*part);
        let cells = circuit.cells(&inputs_of(spend, *part));
        let seed = std::array::from_fn(|_| rng.next_u64() as u8);
        let proof = prove_with_seed(circuit, &index, &commitment, &statement, &cells, &seed).proof;
        let (commitments, claims) = verify(&commitment, &statement, &proof, circuit.log_rows).expect("a reduction");
        let claims: Vec<Vec<u8>> = pcs_claims(&commitment, &commitments, &claims).iter().map(|c| c.encode()).collect();
        let block = PcsFrame::of(claims.clone());
        let data = calldata(&statement, &proof).unwrap();
        let outcome = chain.call(address, &data, &block);
        assert_eq!(outcome.output, Some(VERIFIED.to_vec()), "the contract accepts the {part:?} proof");
        let mut wrong = statement;
        wrong.y[0] ^= 1;
        let bad = calldata(&wrong, &proof).unwrap();
        assert_ne!(chain.call(address, &bad, &block).output, Some(VERIFIED.to_vec()), "a wrong y is refused");
        println!("{part:?}: 2^{} rows, calldata {} bytes, claims {}, execution {}", circuit.log_rows, data.len(), claims.len(), outcome.execution);
        out.push(Verified { data, claims, execution: outcome.execution });
    }
    out
}

#[test]
#[ignore]
fn tint_gas_report() {
    let shape = Shape::from_env();
    let split = std::env::var("TINT_PART").is_ok_and(|p| p == "split");
    let mut rng = Rng::new(0x6A6);
    let spend = random_spend(shape, || rng.next_u64());
    let verified = if split {
        let inputs: Vec<(Spend, Part)> = (0..shape.inputs).map(|k| (spend.only_input(k), Part::Input)).collect();
        let mut v = verify_all(&circuit_of(shape.input_part(), Part::Input), &inputs, &mut rng);
        v.extend(verify_all(&circuit_of(shape.balance_part(), Part::Balance), &[(spend, Part::Balance)], &mut rng));
        v
    } else {
        verify_all(&circuit_of(shape, Part::Full), &[(spend, Part::Full)], &mut rng)
    };
    let data: Vec<u8> = verified.iter().flat_map(|v| v.data.clone()).collect();
    let execution: u64 = verified.iter().map(|v| v.execution).sum();
    let block = PcsFrame::of(verified.iter().flat_map(|v| v.claims.clone()));
    let gas = block.tx_gas(&data, execution);
    let piop = frame_tx_gas(&data, execution, &[], 0);
    println!("shape     {shape:?}{}", if split { " (split)" } else { "" });
    println!("proofs    {}", verified.len());
    println!("calldata  {} bytes; claims {}; frame {} bytes", data.len(), block.claims().len(), block.data().len());
    println!("execution {execution}");
    println!("standard  {}  floor {}  total {}", gas.standard, gas.floor, gas.total);
    println!("PIOP      {}  (standard {}, floor {})", piop.total, piop.standard, piop.floor);
    println!(
        "BENCH tint proofs={} calldata={} piop={} claims={} execution={} total={}",
        verified.len(),
        data.len(),
        piop.total,
        block.claims().len(),
        execution,
        gas.total
    );
}
