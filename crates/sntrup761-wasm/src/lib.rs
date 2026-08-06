//! WebAssembly bindings for the [`sntrup761`] post-quantum KEM.
//!
//! This crate is a thin forwarding layer: every function delegates to
//! [`sntrup761`] and performs only the marshalling required to cross the
//! wasm/JS boundary. No cryptographic logic lives here.
//!
//! [`sntrup761`]: https://github.com/mikelodder7/sntrup761

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wasm_bindgen::prelude::*;

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of sntrup761's `js` feature.
fn fresh_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("getrandom entropy source failed");
    ChaCha20Rng::from_seed(seed)
}

/// Wave 1 smoke test: generate a keypair and return the public key bytes.
///
/// Proves the toolchain end-to-end: sntrup761 compiles to wasm32-unknown-unknown,
/// the `js` feature wires getrandom to `crypto.getRandomValues`, and the
/// `#[wasm_bindgen]` annotation produces a JS-callable export. Replaced by the
/// full API surface in Wave 2.
#[wasm_bindgen]
pub fn smoke_keygen() -> Vec<u8> {
    let (public_key, _secret_key) = sntrup761::generate_key(fresh_rng());
    public_key.as_ref().to_vec()
}
