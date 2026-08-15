use js_sys::{Object, Reflect, Uint8Array};
use sntrup761::rand::SeedableRng;
use sntrup761::rand_chacha::ChaCha20Rng;
use std::format;
use wasm_bindgen::prelude::*;

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of the adapter crate's `getrandom` configuration.
pub(crate) fn fresh_rng() -> ChaCha20Rng {
    let mut seed = [0u8; sntrup761::SEED_SIZE];
    getrandom::fill(&mut seed).expect("getrandom entropy source failed");
    ChaCha20Rng::from_seed(seed)
}

/// Convert a fallible result into a JS-throwable [`JsError`].
pub(crate) fn to_js<T, E: core::fmt::Display>(res: Result<T, E>) -> Result<T, JsError> {
    res.map_err(|e| JsError::new(&format!("{e}")))
}

/// Convert a core keypair into the public JavaScript record shape.
pub(crate) fn key_pair(pair: sntrup761::KeyPair) -> Object {
    js_pair(
        "publicKey",
        pair.encapsulation_key.as_ref(),
        "secretKey",
        pair.decapsulation_key.as_ref(),
    )
}

/// Convert a core encapsulation into the public JavaScript record shape.
pub(crate) fn encapsulation(encapsulation: sntrup761::Encapsulation) -> Object {
    js_pair(
        "ciphertext",
        encapsulation.ciphertext.as_ref(),
        "sharedSecret",
        encapsulation.shared_secret.as_ref(),
    )
}

fn js_pair(name_a: &str, a: &[u8], name_b: &str, b: &[u8]) -> Object {
    let obj = Object::new();
    Reflect::set(&obj, &name_a.into(), &Uint8Array::from(a)).expect("set property");
    Reflect::set(&obj, &name_b.into(), &Uint8Array::from(b)).expect("set property");
    obj
}

/// Interpret `seed` as a 32-byte fixed array.
pub(crate) fn seed32(seed: &[u8]) -> Result<[u8; sntrup761::SEED_SIZE], JsError> {
    seed.try_into()
        .map_err(|_| JsError::new("seed must be exactly 32 bytes"))
}
