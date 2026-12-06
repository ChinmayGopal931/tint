// Tint spike (not part of leanPCS). Drives `spikes/whir-leanpcs/pool` (a Keccak-note pool on Tint's skew-MMR) on the
// prototype's EVM: deposits rebuild the accumulator the proofs use, then a whole spend runs and is measured.
//! `cargo test --release -p evm --test tint_pool -- --ignored --nocapture` (run.sh copies the pool's bytecode first).
//! `TINT_PART=split` spends five inputs (5x5x2, six proofs, six claim frames); `TINT_CIPHERTEXT=bytes` sizes each
//! output's ciphertext (default 258, Tint's X25519 envelope; 1,314 with an ML-KEM-768 ciphertext).

use evm::quotient::{calldata, contract, deploy, pcs_claims};
use evm_link::machine::{CALLER, Chain, Frame, PcsFrame, frame_tx_gas};
use primitives::hash::hash as keccak256;
use primitives::test_rng::Rng;
use quotient::circuit::Circuit;
use quotient::opening::Commitment;
use quotient::protocol::{Index, prove_with_seed, verify};
use quotient::tint::{Part, Shape, Spend, circuit_of, commitment, inputs_of, random_spend};
use revm::primitives::{Address, U256};

const POOL: &str = include_str!("pool/TintLean.hex");
const TOKEN: &str = include_str!("pool/MockToken.hex");

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim().trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn word_addr(a: &[u8]) -> [u8; 32] {
    let mut w = [0; 32];
    w[32 - a.len()..].copy_from_slice(a);
    w
}

fn word_u(v: u128) -> [u8; 32] {
    word_addr(&v.to_be_bytes())
}

/// An ABI argument: a static word, `bytes`, or `bytes32[]`.
enum Arg {
    W([u8; 32]),
    Bytes(Vec<u8>),
    Words(Vec<[u8; 32]>),
}

fn encode(signature: &str, args: &[Arg]) -> Vec<u8> {
    let mut head = keccak256(signature.as_bytes())[..4].to_vec();
    let mut tail: Vec<u8> = vec![];
    let head_len = 32 * args.len();
    let mut heads = vec![];
    for arg in args {
        match arg {
            Arg::W(w) => heads.push(*w),
            Arg::Bytes(b) => {
                heads.push(word_u((head_len + tail.len()) as u128));
                tail.extend(word_u(b.len() as u128));
                tail.extend(b);
                tail.resize(tail.len().div_ceil(32) * 32, 0);
            }
            Arg::Words(ws) => {
                heads.push(word_u((head_len + tail.len()) as u128));
                tail.extend(word_u(ws.len() as u128));
                ws.iter().for_each(|w| tail.extend(w));
            }
        }
    }
    heads.iter().for_each(|w| head.extend(w));
    head.extend(tail);
    head
}

/// A verifier of `circuit`, deployed, with its index and commitment.
struct Verifier {
    address: Address,
    index: Index,
    commitment: Commitment,
    circuit: Circuit,
}

fn verifier(chain: &mut Chain, circuit: Circuit) -> Verifier {
    let index = Index::new(&circuit);
    let commitment = Commitment::of(index.commit());
    let (address, _) = deploy(chain, &contract(circuit.log_rows), &commitment, Address::with_last_byte(0x0e));
    Verifier { address: address.expect("a verifier"), index, commitment, circuit }
}

/// A proof of `part` of `spend` with `v`: the 208 proof bytes the pool forwards, and its claims, encoded.
fn prove(v: &Verifier, spend: &Spend, part: Part, rng: &mut Rng) -> (Vec<u8>, Vec<Vec<u8>>) {
    let statement = spend.statement_of(part);
    let cells = v.circuit.cells(&inputs_of(spend, part));
    let seed = std::array::from_fn(|_| rng.next_u64() as u8);
    let proof = prove_with_seed(&v.circuit, &v.index, &v.commitment, &statement, &cells, &seed).proof;
    let (commitments, claims) = verify(&v.commitment, &statement, &proof, v.circuit.log_rows).expect("a reduction");
    let claims = pcs_claims(&v.commitment, &commitments, &claims).iter().map(|c| c.encode()).collect();
    let data = calldata(&statement, &proof).unwrap();
    (data[64..data.len() - 1].to_vec(), claims)
}

fn median(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    v[v.len() / 2]
}

#[test]
#[ignore]
fn tint_pool_end_to_end() {
    let split = std::env::var("TINT_PART").is_ok_and(|p| p == "split");
    let ct_len: usize = std::env::var("TINT_CIPHERTEXT").map_or(258, |v| v.parse().unwrap());
    let shape = Shape::parse(if split { "5,5,2,mmr" } else { "1,1,1,mmr" });
    let mut rng = Rng::new(0x9001);
    let mut spend = random_spend(shape, || rng.next_u64());
    let mut chain = Chain::default();

    // Verifiers, the token (at the spend's asset address) and the pool.
    let (one, input, balance) = if split {
        let i = verifier(&mut chain, circuit_of(shape.input_part(), Part::Input));
        let b = verifier(&mut chain, circuit_of(shape.balance_part(), Part::Balance));
        (None, Some(i), Some(b))
    } else {
        (Some(verifier(&mut chain, circuit_of(shape, Part::Full))), None, None)
    };
    let zero = Address::ZERO;
    let addr_of = |v: &Option<Verifier>| v.as_ref().map_or(zero, |v| v.address);
    let (token, _) = chain.deploy(&unhex(TOKEN));
    let asset = Address::from_slice(&spend.asset);
    let token_code = chain.code(token.expect("a token"));
    chain.install(asset, &token_code);
    let mut init = unhex(POOL);
    for a in [addr_of(&one), addr_of(&input), addr_of(&balance)] {
        init.extend(word_addr(a.as_slice()));
    }
    let (pool, _) = chain.deploy(&init);
    let pool = pool.expect("a pool");
    let none = PcsFrame::default();
    let mint = |chain: &mut Chain, to: Address, amount: u128| {
        let data = encode("mint(address,uint256)", &[Arg::W(word_addr(to.as_slice())), Arg::W(word_u(amount))]);
        assert!(chain.transact(CALLER, asset, &data, U256::ZERO, &none).output.is_some());
    };
    mint(&mut chain, pool, 1 << 120);
    let recipients: Vec<Address> = (0..shape.withdrawals.max(1)).map(|k| Address::with_last_byte(0x50 + k as u8)).collect();
    for r in &recipients {
        mint(&mut chain, *r, 1); // existing holders: their balance slot is already written
    }

    // Rebuild the accumulator by deposits.
    let mut deposit_gas = vec![];
    for e in &spend.appended {
        let out = chain.transact(CALLER, pool, &encode("deposit(bytes32)", &[Arg::W(*e)]), U256::ZERO, &none);
        assert!(out.output.is_some(), "a deposit");
        deposit_gas.push(out.execution);
    }
    let hist = spend.appended.len() as u128;
    let live: Vec<[u8; 32]> = spend.roots.iter().copied().take_while(|r| *r != [0; 32]).collect();
    assert!(spend.roots[live.len()..].iter().all(|r| *r == [0; 32]), "a contiguous frontier");

    // Bind the proofs to the sender and the recipients, as the pool does.
    let mut bind_pre = word_addr(CALLER.as_slice()).to_vec();
    recipients.iter().for_each(|r| bind_pre.extend(word_addr(r.as_slice())));
    spend.bind = keccak256(&bind_pre);
    let a = spend.asset;
    let cts: Vec<u8> = (0..shape.outputs * ct_len).map(|i| (i % 251) as u8 + 1).collect();

    let (data, frames) = if split {
        let (i, b) = (input.as_ref().unwrap(), balance.as_ref().unwrap());
        let mut proofs = vec![];
        let mut before = vec![];
        for k in 0..shape.inputs {
            let (p, claims) = prove(i, &spend.only_input(k), Part::Input, &mut rng);
            proofs.extend(p);
            before.extend(PcsFrame::of(claims).frames());
        }
        let (p, claims) = prove(b, &spend, Part::Balance, &mut rng);
        proofs.extend(p);
        let mut frame = PcsFrame::of(claims);
        frame.before = before;
        let mut args = vec![];
        spend.inputs.iter().for_each(|n| args.push(Arg::W(n.nullifier(&a))));
        spend.inputs.iter().for_each(|n| args.push(Arg::W(word_addr(&n.policy_address))));
        spend.inputs.iter().for_each(|n| args.push(Arg::W(n.link(&a))));
        spend.outputs.iter().for_each(|o| args.push(Arg::W(commitment(&a, o.amount, &o.policy_hash, &o.npk, &o.random))));
        spend.withdrawals.iter().for_each(|w| args.push(Arg::W(word_u(*w))));
        args.push(Arg::W(word_addr(&a)));
        recipients.iter().for_each(|r| args.push(Arg::W(word_addr(r.as_slice()))));
        args.extend([Arg::W(word_u(hist)), Arg::Words(live.clone()), Arg::Bytes(proofs), Arg::Bytes(cts)]);
        let sig = "spendSplit(bytes32[5],address[5],bytes32[5],bytes32[5],uint128[2],address,address[2],uint256,bytes32[],bytes,bytes)";
        (encode(sig, &args), frame)
    } else {
        let (p, claims) = prove(one.as_ref().unwrap(), &spend, Part::Full, &mut rng);
        let (n, o) = (&spend.inputs[0], &spend.outputs[0]);
        let args = vec![
            Arg::W(n.nullifier(&a)),
            Arg::W(word_addr(&n.policy_address)),
            Arg::W(commitment(&a, o.amount, &o.policy_hash, &o.npk, &o.random)),
            Arg::W(word_u(spend.withdrawals[0])),
            Arg::W(word_addr(&a)),
            Arg::W(word_addr(recipients[0].as_slice())),
            Arg::W(word_u(hist)),
            Arg::Words(live.clone()),
            Arg::Bytes(p),
            Arg::Bytes(cts),
        ];
        let sig = "spend(bytes32,address,bytes32,uint128,address,address,uint256,bytes32[],bytes,bytes)";
        (encode(sig, &args), PcsFrame::of(claims))
    };

    // Refusals first, on copies of the chain: another sender (so another bind), a stale frontier.
    let other = Address::with_last_byte(0x77);
    assert!(chain.clone().transact(other, pool, &data, U256::ZERO, &frames).output.is_none(), "another sender is refused");
    let mut stale = data.clone();
    let hist_at = 4 + 32 * if split { 5 * 4 + 2 + 1 + 2 } else { 6 };
    stale[hist_at + 31] ^= 1;
    assert!(chain.clone().transact(CALLER, pool, &stale, U256::ZERO, &frames).output.is_none(), "a stale frontier is refused");

    let out = chain.transact(CALLER, pool, &data, U256::ZERO, &frames);
    assert!(out.output.is_some(), "the spend goes through");
    let replay = chain.clone().transact(CALLER, pool, &data, U256::ZERO, &frames);
    assert!(replay.output.is_none(), "a replay is refused");
    let frame_data: Vec<u8> = frames.frames().iter().flat_map(|f: &Frame| f.data.clone()).collect();
    let claims = frames.frames().len() * 3;
    let gas = frame_tx_gas(&data, out.execution, &frame_data, claims);
    let legacy = 21_000 + evm_link::machine::calldata_gas(&data) + out.execution;
    println!("shape     {shape:?}{}; ciphertext {ct_len} B per output", if split { " (split)" } else { "" });
    println!("deposits  {} (median execution {}, last 100 median {})", deposit_gas.len(), median(deposit_gas.clone()), median(deposit_gas[deposit_gas.len() - 100..].to_vec()));
    println!("spend     calldata {} B, frames {} ({} B), claims {claims}, execution {}", data.len(), frames.frames().len(), frame_data.len(), out.execution);
    println!("total     frame transaction (EIP draft accounting) standard {} floor {} total {}; as a legacy call {legacy}", gas.standard, gas.floor, gas.total);
    println!("BENCH pool split={split} ciphertext={ct_len} calldata={} execution={} total={} deposit={}", data.len(), out.execution, gas.total, median(deposit_gas[deposit_gas.len() - 100..].to_vec()));
}
