use js_sys::Uint8Array;
use sntrup761::{CompressedDecapsulationKey, DecapsulationKey};
use wasm_bindgen::prelude::*;

use crate::convert::to_js;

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
