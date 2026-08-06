//! Decapsulation (the upstream `dcap` feature group): recover the shared
//! secret from a ciphertext using either a full or compressed secret key.

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;

/// Decapsulate a ciphertext with a secret key.
///
/// `secretKey` must be 1763 bytes, `ciphertext` must be 1039 bytes.
/// Returns the 32-byte `sharedSecret`. IND-CCA2 implicit rejection: always
/// returns a key, even on malformed input (pseudorandom on failure).
#[wasm_bindgen(js_name = "decapsulate")]
pub fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Uint8Array, JsError> {
    let sk = sntrup761::DecapsulationKey::try_from(secret_key)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let ct = sntrup761::Ciphertext::try_from(ciphertext)
        .map_err(|e| JsError::new(&e.to_string()))?;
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
    let compressed = sntrup761::CompressedDecapsulationKey::try_from(compressed_secret_key)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let ct = sntrup761::Ciphertext::try_from(ciphertext)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let shared_secret = compressed.decapsulate(&ct);
    Ok(Uint8Array::from(shared_secret.as_ref()))
}
