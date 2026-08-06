//! Host-entropy RNG seeding.

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of sntrup761's `js` feature.
pub(crate) fn fresh_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("getrandom entropy source failed");
    ChaCha20Rng::from_seed(seed)
}
