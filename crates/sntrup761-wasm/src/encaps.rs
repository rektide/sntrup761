//! Encapsulation (the upstream `ecap` feature group): produce a ciphertext
//! and shared secret from a public key, randomly or deterministically.

use js_sys::Object;
use wasm_bindgen::prelude::*;

use crate::marshal::{js_pair, seed32};
use crate::rng::fresh_rng;

/// Encapsulate a public key using host-provided randomness.
///
/// `publicKey` must be exactly 1158 bytes. Returns
/// `{ ciphertext: Uint8Array(1039), sharedSecret: Uint8Array(32) }`.
#[wasm_bindgen(js_name = "encapsulate")]
pub fn encapsulate(public_key: &[u8]) -> Result<Object, JsError> {
    let pk = sntrup761::EncapsulationKey::try_from(public_key)
        .map_err(|e| JsError::new(&e.to_string()))?;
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
    let pk = sntrup761::EncapsulationKey::try_from(public_key)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let (ciphertext, shared_secret) = pk.encapsulate_deterministic(seed32(seed)?);
    Ok(js_pair(
        "ciphertext",
        ciphertext.as_ref(),
        "sharedSecret",
        shared_secret.as_ref(),
    ))
}
