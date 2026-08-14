//! WebAssembly/JS bindings for the sntrup761 KEM.
//!
//! This module is a thin marshalling layer: every function delegates to the
//! core crate's crypto API ([`sntrup761::generate_key`],
//! [`sntrup761::EncapsulationKey::encapsulate`],
//! [`DecapsulationKey::decapsulate`]) and performs only the boundary work
//! required to cross the wasm/JS boundary — `&[u8]` ↔ `Uint8Array` in,
//! `Uint8Array`/JS-object out. No cryptographic logic lives here.
//!
//! Functions are exported with camelCase JS names via `js_name`. Multi-valued
//! Rust returns (tuples like `(EncapsulationKey, DecapsulationKey)`) become JS
//! objects with named fields.
//!
//! Build through `bindings/npm/scripts/build.ts`, which prevents the core
//! crate's native-only rustflags from leaking into the wasm32 target.

use js_sys::{Number, Object, Reflect, Uint8Array};
use sntrup761::rand::SeedableRng;
use sntrup761::rand_chacha::ChaCha20Rng;
use std::format;
use wasm_bindgen::prelude::*;

use sntrup761::{CompressedDecapsulationKey, DecapsulationKey, EncapsulationKey};

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of the adapter crate's `getrandom` configuration.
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

/// Interpret `seed` as a 32-byte fixed array.
fn seed32(seed: &[u8]) -> Result<[u8; 32], JsError> {
    seed.try_into()
        .map_err(|_| JsError::new("seed must be exactly 32 bytes"))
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
    set("publicKey", sntrup761::PUBLIC_KEY_SIZE);
    set("secretKey", sntrup761::SECRET_KEY_SIZE);
    set("ciphertext", sntrup761::CIPHERTEXT_SIZE);
    set("sharedSecret", sntrup761::SHARED_SECRET_SIZE);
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
    let (public_key, secret_key) = sntrup761::generate_key(fresh_rng());
    js_pair(
        "publicKey",
        public_key.as_ref(),
        "secretKey",
        secret_key.as_ref(),
    )
}

/// Deterministically generate a keypair from a 32-byte seed.
///
/// Returns `{ publicKey, secretKey }`. The same seed always yields the same
/// keypair (uses ChaCha20Rng internally).
#[wasm_bindgen(js_name = "generateKeyFromSeed")]
pub fn generate_key_from_seed(seed: &[u8]) -> Result<Object, JsError> {
    let (public_key, secret_key) = sntrup761::generate_key_from_seed(seed32(seed)?);
    Ok(js_pair(
        "publicKey",
        public_key.as_ref(),
        "secretKey",
        secret_key.as_ref(),
    ))
}

/// Derive the public key embedded in a full secret key.
///
/// The secret key layout contains the public key bytes; this extracts them
/// without exposing any secret material. (Upstream: `impl From<&DecapsulationKey>
/// for EncapsulationKey`.)
#[wasm_bindgen(js_name = "derivePublicKey")]
pub fn derive_public_key(secret_key: &[u8]) -> Result<Uint8Array, JsError> {
    let sk = to_js(DecapsulationKey::try_from(secret_key))?;
    let public_key = EncapsulationKey::from(&sk);
    Ok(Uint8Array::from(public_key.as_ref()))
}

/// Generate a compressed secret key (32-byte seed) using host randomness.
#[wasm_bindgen(js_name = "generateCompressedSecretKey")]
pub fn generate_compressed_secret_key() -> Uint8Array {
    let compressed = CompressedDecapsulationKey::generate(fresh_rng());
    Uint8Array::from(compressed.as_ref())
}

/// Expand a compressed secret key into the full keypair.
///
/// Returns `{ publicKey, secretKey }`. Reconstructs the 1763-byte secret key
/// and 1158-byte public key from the 32-byte seed.
#[wasm_bindgen(js_name = "expandCompressedSecretKey")]
pub fn expand_compressed_secret_key(compressed_secret_key: &[u8]) -> Result<Object, JsError> {
    let compressed = to_js(CompressedDecapsulationKey::try_from(compressed_secret_key))?;
    let (public_key, secret_key) = compressed.expand();
    Ok(js_pair(
        "publicKey",
        public_key.as_ref(),
        "secretKey",
        secret_key.as_ref(),
    ))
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

/// Deterministically encapsulate from a 32-byte seed.
///
/// The same `publicKey` and `seed` always produce the same ciphertext and
/// shared secret.
#[wasm_bindgen(js_name = "encapsulateDeterministic")]
pub fn encapsulate_deterministic(public_key: &[u8], seed: &[u8]) -> Result<Object, JsError> {
    let pk = to_js(EncapsulationKey::try_from(public_key))?;
    let (ciphertext, shared_secret) = pk.encapsulate_deterministic(seed32(seed)?);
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
    let ct = to_js(sntrup761::Ciphertext::try_from(ciphertext))?;
    let shared_secret = sk.decapsulate(&ct);
    Ok(Uint8Array::from(shared_secret.as_ref()))
}

/// Decapsulate using a compressed secret key.
///
/// Expands the full key internally and decapsulates in one step. If
/// decapsulating multiple ciphertexts with the same compressed key, prefer
/// `expandCompressedSecretKey` once then `decapsulate` for each.
#[wasm_bindgen(js_name = "decapsulateCompressed")]
pub fn decapsulate_compressed(
    compressed_secret_key: &[u8],
    ciphertext: &[u8],
) -> Result<Uint8Array, JsError> {
    let compressed = to_js(CompressedDecapsulationKey::try_from(compressed_secret_key))?;
    let ct = to_js(sntrup761::Ciphertext::try_from(ciphertext))?;
    let shared_secret = compressed.decapsulate(&ct);
    Ok(Uint8Array::from(shared_secret.as_ref()))
}
