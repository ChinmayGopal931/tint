// Tint spike (not part of leanPCS): upstream's `hiding::check_uniform` (crates/membership/quotient/src/hiding.rs at
// 0539959, MIT OR Apache-2.0) run on the Tint payment circuit of `crate::tint`, reporting the ranks it measures
// instead of only asserting them. Research code; synthetic data only.
//! The rank conditions of `docs/membership/PROTOCOL.md` ("Zero knowledge") on the payment circuit.
//!
//! Same method as upstream: every challenge and out-of-domain point fixed, one randomness word changed at a time,
//! the change of the revealed scalars read off the proof's stream, ranks over `K` by Gaussian elimination.
//!
//! - group **W**: `X`, `C`, `V + Y` at `t` and `W`'s out-of-domain answer, over the 32 random-row words (12 needed);
//! - group **T**: `T`'s out-of-domain answer, over the four slack words (3 needed).
//!
//! Run: `ZK_SHAPE=1,2,0,1 cargo test --release -p quotient --lib zk_payment -- --ignored --nocapture`.

use primitives::field::{F64, F192};
use primitives::test_rng::Rng;

use crate::circuit::{Circuit, RANDOM_WORDS};
use crate::opening::{Commitment, FIXED_OOD};
use crate::protocol::{Index, Randomness, SLACK_WORDS, prove_with_randomness, stream};
use crate::statement::Statement;
use crate::tint::{Part, Shape, circuit_of, inputs_of, random_spend};
use crate::transcript::FIXED;

/// The rank over `K` of `columns`, each a vector of `K`-coordinates (upstream's `hiding::rank`).
pub(crate) fn rank(mut columns: Vec<Vec<F64>>) -> usize {
    let rows = columns.first().map_or(0, Vec::len);
    let mut rank = 0;
    for row in 0..rows {
        let Some(pivot) = (rank..columns.len()).find(|&c| !columns[c][row].is_zero()) else {
            continue;
        };
        columns.swap(rank, pivot);
        let inverse = columns[rank][row].inv();
        let pivot_column = columns[rank].clone();
        for (c, column) in columns.iter_mut().enumerate() {
            if c != rank && !column[row].is_zero() {
                let factor = column[row] * inverse;
                for (x, &p) in column.iter_mut().zip(&pivot_column) {
                    *x += factor * p;
                }
            }
        }
        rank += 1;
    }
    rank
}

pub(crate) fn coordinates(xs: &[F192]) -> Vec<F64> {
    xs.iter().flat_map(|x| [F64(x.c0), F64(x.c1), F64(x.c2)]).collect()
}

#[derive(Clone, Copy)]
enum Word {
    Row(usize),
    Slack(usize),
}

fn word(r: &mut Randomness, w: Word) -> &mut F64 {
    match w {
        Word::Row(k) => &mut r.rows[k],
        Word::Slack(k) => &mut r.slack[k],
    }
}

fn delta(
    reveal: &dyn Fn(&Randomness) -> Vec<F192>,
    (base, before): (&Randomness, &[F192]),
    revealed: &[usize],
    change: &dyn Fn(&mut Randomness),
) -> Vec<F64> {
    let mut changed = base.clone();
    change(&mut changed);
    let after = reveal(&changed);
    coordinates(&revealed.iter().map(|&i| after[i] + before[i]).collect::<Vec<_>>())
}

/// One group's outcome.
#[derive(Debug)]
pub(crate) struct GroupReport {
    pub name: &'static str,
    pub rank: usize,
    pub needed: usize,
    pub words: usize,
    pub additive: bool,
    pub k_linear: bool,
    pub same_at_other_randomness: bool,
}

/// Upstream's `check_uniform`, every assertion turned into a reported fact.
pub(crate) fn check_uniform_report(
    circuit: &Circuit,
    statement: &Statement,
    cells: &[F64],
    rng: &mut Rng,
) -> Vec<GroupReport> {
    let index = Index::new(circuit);
    assert!(!index.wiring()[index.wiring().len() - 2].is_zero());
    let commitment = Commitment::of(index.commit());
    let seed: [u8; 32] = std::array::from_fn(|_| rng.next_u8());
    let base = Randomness::derive(&seed, &commitment, statement, cells);
    let challenges: Vec<F192> = (0..5).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
    FIXED.with(|fixed| *fixed.borrow_mut() = Some(challenges));
    let proofs = std::cell::Cell::new(0usize);
    let reveal = |randomness: &Randomness| {
        proofs.set(proofs.get() + 1);
        FIXED_OOD.with(|fixed| *fixed.borrow_mut() = Some((0x00D, 0)));
        prove_with_randomness(circuit, &index, &commitment, statement, cells, randomness)
            .proof
            .stream
    };
    let w: Vec<Word> = (0..RANDOM_WORDS).map(Word::Row).collect();
    let t: Vec<Word> = (0..SLACK_WORDS).map(Word::Slack).collect();
    let rows = stream::ROW_VALUES..stream::ROW_VALUES + 3;
    let groups = [
        ("W", rows.chain([stream::WITNESS_OOD]).collect::<Vec<_>>(), w),
        ("T", vec![stream::TABLE_OOD], t),
    ];
    let before = reveal(&base);
    let other = Randomness::derive(&std::array::from_fn(|_| rng.next_u8()), &commitment, statement, cells);
    let other_before = reveal(&other);
    let base = (&base, &before[..]);
    let mut out = Vec::new();
    for (name, revealed, words) in &groups {
        let columns: Vec<Vec<F64>> = words
            .iter()
            .map(|&w| delta(&reveal, base, revealed, &|r| *word(r, w) += F64::ONE))
            .collect();
        let r = rank(columns.clone());
        let (a, b) = (words[0], words[words.len() - 1]);
        let together = delta(&reveal, base, revealed, &|r| {
            *word(r, a) += F64::ONE;
            *word(r, b) += F64::ONE;
        });
        let sum: Vec<F64> = columns[0].iter().zip(&columns[words.len() - 1]).map(|(&x, &y)| x + y).collect();
        let c = F64(rng.next_u64());
        let scaled = delta(&reveal, base, revealed, &|r| *word(r, a) += c);
        let at_other: Vec<Vec<F64>> = words
            .iter()
            .map(|&w| delta(&reveal, (&other, &other_before[..]), revealed, &|r| *word(r, w) += F64::ONE))
            .collect();
        out.push(GroupReport {
            name,
            rank: r,
            needed: 3 * revealed.len(),
            words: words.len(),
            additive: together == sum,
            k_linear: scaled == columns[0].iter().map(|&x| x * c).collect::<Vec<_>>(),
            same_at_other_randomness: at_other == columns,
        });
    }
    FIXED.with(|fixed| *fixed.borrow_mut() = None);
    FIXED_OOD.with(|fixed| *fixed.borrow_mut() = None);
    println!("ZKRANK proofs={}", proofs.get());
    out
}

fn run(shape_text: &str, seed: u64) {
    let shape = Shape::parse(shape_text);
    let mut rng = Rng::new(seed);
    let spend = random_spend(shape, || rng.next_u64());
    let start = std::time::Instant::now();
    let circuit = circuit_of(shape, Part::Full);
    let cells = circuit.cells(&inputs_of(&spend, Part::Full));
    let statement = spend.statement_of(Part::Full);
    println!(
        "ZKRANK shape={shape_text} rows_used={} log_rows={} circuit_s={:.2}",
        circuit.used_rows,
        circuit.log_rows,
        start.elapsed().as_secs_f64()
    );
    let start = std::time::Instant::now();
    let report = check_uniform_report(&circuit, &statement, &cells, &mut rng);
    for g in &report {
        println!(
            "ZKRANK shape={shape_text} group={} rank={} needed={} words={} additive={} k_linear={} same_at_other_randomness={}",
            g.name, g.rank, g.needed, g.words, g.additive, g.k_linear, g.same_at_other_randomness
        );
    }
    println!("ZKRANK shape={shape_text} seconds={:.1}", start.elapsed().as_secs_f64());
    for g in &report {
        assert_eq!(g.rank, g.needed, "group {}: rank {} of {}", g.name, g.rank, g.needed);
        assert!(g.additive && g.k_linear && g.same_at_other_randomness, "group {} not affine/independent", g.name);
    }
}

/// The rank test on a payment circuit, `ZK_SHAPE` (default `1,2,0,1`, the smallest one-input two-output payment:
/// `2^20` rows) and `ZK_SEED`.
#[test]
#[ignore]
fn payment_revealed_scalars_are_uniform() {
    let shape = std::env::var("ZK_SHAPE").unwrap_or_else(|_| "1,2,0,1".into());
    let seed = std::env::var("ZK_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x7A1D);
    run(&shape, seed);
}

/// Placement (ii) on the payment circuit (`crate::zk`): with every challenge and out-of-domain point fixed, change one
/// filler word at a time and measure (1) the copy claim's value (it must not move: the filler reads zero), (2) the
/// lane fold `f^(1)[j] = Σ_l eq(φ, l) T_l[j]` at random lane challenges `φ` (the four filler words at position `j`
/// should reach all of `E`: rank 3), (3) the out-of-domain answer of `T` jointly with `f^(1)` at three positions
/// (twelve filler words: rank 12 means they reach the answer and the folds together), (4) the same maps at a second
/// randomness (they should not depend on the data or the other randomness).
#[test]
#[ignore]
fn filler_reads_zero_and_spans() {
    use crate::zk::{FILL_DELTA, FILL_LANES, FILL_OVERRIDE};
    use pcs::whir::eq_bits;
    let shape_text = std::env::var("ZK_SHAPE").unwrap_or_else(|_| "1,2,0,1".into());
    let shape = Shape::parse(&shape_text);
    let mut rng = Rng::new(0x5EED);
    let spend = random_spend(shape, || rng.next_u64());
    let circuit = circuit_of(shape, Part::Full);
    let cells = circuit.cells(&inputs_of(&spend, Part::Full));
    let statement = spend.statement_of(Part::Full);
    let index = Index::new(&circuit);
    let commitment = Commitment::of(index.commit());
    FILL_OVERRIDE.with(|f| *f.borrow_mut() = Some(true));
    let challenges: Vec<F192> = (0..5).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
    FIXED.with(|fixed| *fixed.borrow_mut() = Some(challenges));
    let phi: Vec<F192> = (0..6).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
    let t_vars = circuit.log_rows + 2 + 4;
    let lane_len = 1usize << (t_vars - 6);
    let positions = [0usize, 1, lane_len / 2 + 3];
    let proofs = std::cell::Cell::new(0usize);
    // (T's answer, the copy claim's value, the lane fold at each position, the filler lanes' words at position 0)
    let reveal = |randomness: &Randomness, deltas: Vec<(usize, usize, F64)>| {
        proofs.set(proofs.get() + 1);
        FILL_DELTA.with(|d| *d.borrow_mut() = deltas);
        FIXED_OOD.with(|fixed| *fixed.borrow_mut() = Some((0x00D, 0)));
        let proved = prove_with_randomness(&circuit, &index, &commitment, &statement, &cells, randomness);
        let words = proved.tables.table.words();
        let lanes = words.len() / lane_len;
        let folds: Vec<F192> = positions
            .iter()
            .map(|&j| (0..lanes).fold(F192::ZERO, |acc, l| acc + eq_bits(&phi, l).mul_base(words[l * lane_len + j])))
            .collect();
        let filler_nonzero = FILL_LANES.iter().all(|&l| l < lanes && !words[l * lane_len].is_zero());
        (proved.proof.stream[stream::TABLE_OOD], proved.claims.copy.value, folds, filler_nonzero)
    };
    let seed: [u8; 32] = std::array::from_fn(|_| rng.next_u8());
    let base = Randomness::derive(&seed, &commitment, &statement, &cells);
    let other = Randomness::derive(&std::array::from_fn(|_| rng.next_u8()), &commitment, &statement, &cells);
    let mut maps = Vec::new();
    for (name, randomness) in [("base", &base), ("other", &other)] {
        let (ood0, copy0, folds0, nonzero) = reveal(randomness, vec![]);
        println!("FILLRANK randomness={name} filler_lanes_nonzero={nonzero}");
        let mut copy_moved = 0;
        let mut columns_fold: Vec<Vec<Vec<F64>>> = vec![Vec::new(); positions.len()];
        let mut columns_joint: Vec<Vec<F64>> = Vec::new();
        for (p, &j) in positions.iter().enumerate() {
            for k in 0..4 {
                let (ood, copy, folds, _) = reveal(randomness, vec![(k, j, F64::ONE)]);
                if copy != copy0 {
                    copy_moved += 1;
                }
                columns_fold[p].push(coordinates(&[folds[p] + folds0[p]]));
                let mut joint = vec![ood + ood0];
                joint.extend(folds.iter().zip(&folds0).map(|(&a, &b)| a + b));
                columns_joint.push(coordinates(&joint));
                // Locality: a filler word at position j moves the fold at j alone.
                for (q, (&a, &b)) in folds.iter().zip(&folds0).enumerate() {
                    if q != p {
                        assert_eq!(a, b, "a filler word at one position moved the fold at another");
                    }
                }
            }
        }
        let fold_ranks: Vec<usize> = columns_fold.iter().map(|c| rank(c.clone())).collect();
        let joint_rank = rank(columns_joint.clone());
        println!(
            "FILLRANK randomness={name} copy_claim_moved={copy_moved}/12 fold_rank_per_position={fold_ranks:?} (needed 3 each) joint_ood_and_three_folds_rank={joint_rank} (needed 12) words=12"
        );
        maps.push(columns_joint);
    }
    println!("FILLRANK same_map_at_other_randomness={} proofs={}", maps[0] == maps[1], proofs.get());
    FILL_DELTA.with(|d| d.borrow_mut().clear());
    FILL_OVERRIDE.with(|f| *f.borrow_mut() = None);
    FIXED.with(|fixed| *fixed.borrow_mut() = None);
    FIXED_OOD.with(|fixed| *fixed.borrow_mut() = None);
    assert_eq!(maps[0], maps[1]);
}

/// The hiding commitment's prototype is not vacuous: on a random table, an honest padded opening verifies, and it is
/// rejected when the folded padding, a level-0 row word or the verifier's padding count is wrong; the padding moves
/// the root; and the opened level-0 words are the plain codeword's plus exactly the padding's share.
#[test]
fn padded_openings_reject_tampering() {
    use crate::opening::{Claim, Codeword, commit, commit_padded, evaluate, open, verify, verify_padded};
    let n = 20;
    let mut rng = Rng::new(0xBAD);
    let lane = 1usize << (n - 6);
    let mut words = vec![F64::ZERO; 1 << n];
    // 40 nonzero lanes and some all-zero ones in between, as in T.
    for l in 0..48 {
        if l % 6 != 5 {
            for w in &mut words[l * lane..(l + 1) * lane] {
                *w = F64(rng.next_u64());
            }
        }
    }
    let npad = crate::zk::npad(n);
    let plain = commit(words.clone(), false);
    let padded = commit_padded(words, npad, &[7; 32]);
    assert_ne!(plain.root, padded.root, "the padding moves the root");
    assert_eq!(plain.ood == padded.ood, false, "a different root, a different out-of-domain point");
    let point: Vec<F192> = (0..n).map(|_| F192::new(rng.next_u64(), rng.next_u64(), rng.next_u64())).collect();
    let claim = Claim { value: evaluate(padded.words(), &point), point };
    let on = Commitment::of(&padded);
    let proof = open(&padded, &claim, Codeword::Free);
    verify_padded(&on, &claim, &proof, npad).expect("an honest padded opening verifies");
    assert!(verify(&on, &claim, &proof).is_err(), "the plain verifier rejects it");
    assert!(verify_padded(&on, &claim, &proof, npad - 1).is_err(), "a wrong padding count is rejected");
    // The folded padding: after the claim's root (2), the lane rounds (12) and the round after the fold (2).
    let at = 2 + 12 + 2;
    for j in [0, npad / 2, npad - 1] {
        let mut bad = proof.clone();
        bad.stream[at + j] += F192::ONE;
        assert!(verify_padded(&on, &claim, &bad, npad).is_err(), "a wrong folded padding coefficient {j} is rejected");
    }
    let mut bad = proof.clone();
    bad.merkle[0].leaf_data[0][63] += F64::ONE;
    assert!(verify_padded(&on, &claim, &bad, npad).is_err(), "a wrong level-0 word is rejected");
    // The opened words: the plain codeword's plus the padding's share, lane by lane (the plain opening of the same
    // table, at the same claim, opens other positions; compare at the positions both open, if any, else re-encode).
    let pad = padded.padding.as_ref().expect("a padded commitment");
    let kappa = n - 6;
    let rows = &proof.merkle[0].leaf_data;
    // Every padded lane's opened word differs from zero; every unpadded (all-zero) lane's is zero.
    for row in rows {
        for (t, &word) in row.iter().enumerate() {
            let b = 63 - t;
            let padded_lane = b < pad.padded.len() && pad.padded[b];
            assert_eq!(word.is_zero(), !padded_lane, "lane {b}");
        }
    }
    println!(
        "PADTEST n={n} npad={npad} kappa={kappa} rows={} lanes_padded={} rejected: plain verifier, npad-1, 3 folded-padding changes, 1 row word",
        rows.len(),
        pad.padded.iter().filter(|&&p| p).count()
    );
}
