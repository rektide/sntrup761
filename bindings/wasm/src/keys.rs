use js_sys::{Object, Uint8Array};
use sntrup761::{CompressedDecapsulationKey, DecapsulationKey, EncapsulationKey};
use wasm_bindgen::prelude::*;

use crate::convert::{fresh_rng, js_pair, seed32, to_js};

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
