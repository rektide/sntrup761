//! WebAssembly/JS bindings for the sntrup761 KEM, gated behind the `wasm`
//! feature.
//!
//! This module is a thin marshalling layer: every function delegates to the
//! crate's own crypto API ([`generate_key`], [`EncapsulationKey::encapsulate`],
//! [`DecapsulationKey::decapsulate`]) and performs only the boundary work
//! required to cross the wasm/JS boundary — `&[u8]` ↔ `Uint8Array` in,
//! `Uint8Array`/JS-object out. No cryptographic logic lives here.
//!
//! Functions are exported with camelCase JS names via `js_name`. Multi-valued
//! Rust returns (tuples like `(EncapsulationKey, DecapsulationKey)`) become JS
//! objects with named fields.
//!
//! Build with `wasm-pack build --features wasm --target web`.

use js_sys::{Number, Object, Reflect, Uint8Array};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::format;
use wasm_bindgen::prelude::*;

use crate::{EncapsulationKey, DecapsulationKey};

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of this crate's `js` feature.
fn fresh_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("getrandom entropy source failed");
    ChaCha20Rng::from_seed(seed)
}

/// Convert a fallible result into a JS-throwable [`JsError`].
fn to_js<T, E: core::fmt::Display>(res: Result<T, E>) -> Result<T, JsError> {
    res.map_err(|e| JsError::new(&format!("{e}")))
}

/// Build a JS object with two named `Uint8Array` fields. Translates Rust tuple
/// returns (e.g. `(EncapsulationKey, DecapsulationKey)`) into named JS values
/// without inventing a wrapper class.
fn js_pair(name_a: &str, a: &[u8], name_b: &str, b: &[u8]) -> Object {
    let obj = Object::new();
    Reflect::set(&obj, &name_a.into(), &Uint8Array::from(a)).expect("set property");
    Reflect::set(&obj, &name_b.into(), &Uint8Array::from(b)).expect("set property");
    obj
}

// ---------------------------------------------------------------------------
// Byte sizes
// ---------------------------------------------------------------------------

/// Return all byte sizes relevant to the KEM.
///
/// Fields are byte lengths: `publicKey` (1158), `secretKey` (1763),
/// `ciphertext` (1039), `sharedSecret` (32), `compressedSecretKey` (32).
/// Values are read from the crate's own constants rather than duplicated.
#[wasm_bindgen(js_name = "sizes")]
pub fn sizes() -> Object {
    let obj = Object::new();
    let set = |name: &str, value: usize| {
        Reflect::set(&obj, &name.into(), &Number::from(value as f64)).expect("set property");
    };
    set("publicKey", crate::PUBLIC_KEY_SIZE);
    set("secretKey", crate::SECRET_KEY_SIZE);
    set("ciphertext", crate::CIPHERTEXT_SIZE);
    set("sharedSecret", crate::SHARED_SECRET_SIZE);
    set("compressedSecretKey", 32);
    obj
}

// ---------------------------------------------------------------------------
// Key generation (kgen)
// ---------------------------------------------------------------------------

/// Generate a keypair using host-provided randomness.
///
/// Returns `{ publicKey: Uint8Array(1158), secretKey: Uint8Array(1763) }`.
#[wasm_bindgen(js_name = "generateKey")]
pub fn generate_key() -> Object {
    let (public_key, secret_key) = crate::generate_key(fresh_rng());
    js_pair(
        "publicKey",
        public_key.as_ref(),
        "secretKey",
        secret_key.as_ref(),
    )
}

// ---------------------------------------------------------------------------
// Encapsulation (ecap)
// ---------------------------------------------------------------------------

/// Encapsulate a public key using host-provided randomness.
///
/// `publicKey` must be exactly 1158 bytes. Returns
/// `{ ciphertext: Uint8Array(1039), sharedSecret: Uint8Array(32) }`.
#[wasm_bindgen(js_name = "encapsulate")]
pub fn encapsulate(public_key: &[u8]) -> Result<Object, JsError> {
    let pk = to_js(EncapsulationKey::try_from(public_key))?;
    let (ciphertext, shared_secret) = pk.encapsulate(fresh_rng());
    Ok(js_pair(
        "ciphertext",
        ciphertext.as_ref(),
        "sharedSecret",
        shared_secret.as_ref(),
    ))
}

// ---------------------------------------------------------------------------
// Decapsulation (dcap)
// ---------------------------------------------------------------------------

/// Decapsulate a ciphertext with a secret key.
///
/// `secretKey` must be 1763 bytes, `ciphertext` must be 1039 bytes. Returns
/// the 32-byte `sharedSecret`. IND-CCA2 implicit rejection: always returns a
/// key, even on malformed input (pseudorandom on failure).
#[wasm_bindgen(js_name = "decapsulate")]
pub fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Uint8Array, JsError> {
    let sk = to_js(DecapsulationKey::try_from(secret_key))?;
    let ct = to_js(crate::Ciphertext::try_from(ciphertext))?;
    let shared_secret = sk.decapsulate(&ct);
    Ok(Uint8Array::from(shared_secret.as_ref()))
}
