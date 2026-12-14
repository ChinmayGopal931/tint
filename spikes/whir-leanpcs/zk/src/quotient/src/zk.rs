// Tint spike (not part of leanPCS): experiments toward a hiding commitment for the payment proof. Research code;
// synthetic data only; nothing here is zero knowledge.
//! A random group for the quotient table `T` inside its own all-zero limb-3 lanes ("placement (ii)").
//!
//! `T`'s coefficient limbs are read `l_0 + Y l_1 + Y^2 l_2 + Y^3 l_3` with `Y^3 = Y + 1`, so `(r, r, 0, r)` reads zero
//! (`protocol::SLACK_WORDS` uses the same pattern for four words). [`fill_quotient_lanes`] fills slot 7 (kind 0,
//! limb 3, digit 1: lanes 28 to 31 of the 64 WHIR lanes) with uniform words and adds each to the same coefficient
//! of slot 1 (limb 0, digit 1: lanes 4 to 7) and slot 3 (limb 1, digit 1: lanes 12 to 15). No polynomial of `T`
//! moves as the copy claim reads it, so no claim value moves; the out-of-domain answer and the lane fold do.
//!
//! Switched on by `TINT_ZK_FILL=1` (read once), so that one binary runs both the plain and the filled prover.

use std::sync::OnceLock;

use primitives::field::F64;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha12Rng;

use crate::protocol::Randomness;

/// The lanes the filler writes (slot 7), and the lanes each filler word is also added to (slots 1 and 3).
pub const FILL_LANES: [usize; 4] = [28, 29, 30, 31];
pub const FILL_PARTNERS: [[usize; 4]; 2] = [[4, 5, 6, 7], [12, 13, 14, 15]];

#[cfg(test)]
thread_local! {
    /// Test-only: force the filler on or off in this thread.
    pub(crate) static FILL_OVERRIDE: std::cell::RefCell<Option<bool>> = const { std::cell::RefCell::new(None) };
    /// Test-only: add `delta` to filler lane `k`'s word `j` (and to its two partners), after the fill.
    pub(crate) static FILL_DELTA: std::cell::RefCell<Vec<(usize, usize, F64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The spike's mode, `TINT_ZK_MODE` (read once): `plain` (default), `fill` (the filler alone), or `hiding` (the
/// filler, and `W` and `T` committed with a padded level 0 and opened and verified as such: "hiding commitment only").
/// `TINT_ZK_FILL=1` is the same as `fill`.
fn mode() -> &'static str {
    static MODE: OnceLock<String> = OnceLock::new();
    MODE.get_or_init(|| match std::env::var("TINT_ZK_MODE") {
        Ok(m) => {
            assert!(["plain", "fill", "hiding"].contains(&m.as_str()), "TINT_ZK_MODE is plain, fill or hiding");
            m
        }
        Err(_) if std::env::var("TINT_ZK_FILL").is_ok_and(|v| v == "1") => "fill".into(),
        Err(_) => "plain".into(),
    })
}

/// Whether the prover fills `T`'s spare lanes: `TINT_ZK_MODE=fill` or `hiding` (or `TINT_ZK_FILL=1`).
pub fn fill_enabled() -> bool {
    #[cfg(test)]
    if let Some(on) = FILL_OVERRIDE.with(|f| *f.borrow()) {
        return on;
    }
    matches!(mode(), "fill" | "hiding")
}

#[cfg(test)]
thread_local! {
    /// Test-only: force the hiding commitment on or off in this thread.
    pub(crate) static HIDING_OVERRIDE: std::cell::RefCell<Option<bool>> = const { std::cell::RefCell::new(None) };
}

/// Whether `W` and `T` get a hiding commitment's padded level 0: `TINT_ZK_MODE=hiding`.
pub fn hiding_enabled() -> bool {
    #[cfg(test)]
    if let Some(on) = HIDING_OVERRIDE.with(|f| *f.borrow()) {
        return on;
    }
    mode() == "hiding"
}

/// Padding words a lane for a table of `n` variables: `nq0 + 2`, `nq0` the level-0 query count. At the target sizes
/// (`n` = 24 and 28) the count is the same at the padded rate (`scripts/padded_queries.py`); the verifier's table is
/// the plain one.
pub fn npad(n: usize) -> usize {
    pcs::whir::config_for_rate(n, 1).expect("a supported WHIR shape").queries[0] + 2
}

/// The seed of table `tag`'s padding: Keccak-256 of a tag and the proof's secret randomness words.
pub fn pad_seed(randomness: &Randomness, tag: &[u8]) -> [u8; 32] {
    let mut bytes = b"tint-spike-zk-pad-v1".to_vec();
    bytes.extend_from_slice(tag);
    for w in randomness.rows.iter().chain(randomness.blind.iter().flatten()).chain(&randomness.slack) {
        bytes.extend(w.0.to_le_bytes());
    }
    primitives::hash::hash(&bytes)
}

/// The filler's key: Keccak-256 of a tag and the proof's other secret randomness words (themselves a KDF of the
/// proof's seed, the statement and the witness: `Randomness::derive`).
pub fn fill_key(randomness: &Randomness) -> [u8; 32] {
    let mut bytes = b"tint-spike-zk-fill-v1".to_vec();
    for w in randomness.rows.iter().chain(randomness.blind.iter().flatten()).chain(&randomness.slack) {
        bytes.extend(w.0.to_le_bytes());
    }
    primitives::hash::hash(&bytes)
}

/// Fill slot 7 of `quotients` (`T`'s kind-0 half: `8 n` words, `n` a slot) with uniform words, each added to the
/// same coefficient of slots 1 and 3 ([`FILL_LANES`], [`FILL_PARTNERS`]). ChaCha12, one stream per run of `2^16`
/// words, keyed by `Keccak-256(key || run)`, in parallel.
pub fn fill_quotient_lanes(quotients: &mut [F64], n: usize, key: [u8; 32]) {
    assert_eq!(quotients.len(), 8 * n);
    let (lo, hi) = quotients.split_at_mut(4 * n);
    let (limb0, limb1) = lo.split_at_mut(2 * n);
    let (slot1, slot3, slot7) = (&mut limb0[n..], &mut limb1[n..], &mut hi[3 * n..]);
    const RUN: usize = 1 << 16;
    parallel::chunks_mut3(&mut *slot7, &mut *slot1, &mut *slot3, RUN, |run, s7, s1, s3| {
        let seed = primitives::hash::hash(&[&key[..], &(run as u64).to_le_bytes()].concat());
        let mut rng = ChaCha12Rng::from_seed(seed);
        for ((a, b), c) in s7.iter_mut().zip(s1.iter_mut()).zip(s3.iter_mut()) {
            let r = F64(rng.next_u64());
            *a = r;
            *b += r;
            *c += r;
        }
    });
    #[cfg(test)]
    FILL_DELTA.with(|d| {
        let lane = n / 4;
        for &(k, j, delta) in d.borrow().iter() {
            let at = k * lane + j;
            slot7[at] += delta;
            slot1[at] += delta;
            slot3[at] += delta;
        }
    });
}
