//! WebAssembly bindings for the [`sntrup761`] post-quantum key encapsulation mechanism.
//!
//! This crate is a thin forwarding layer: every function delegates to [`sntrup761`]
//! and performs only the marshalling required to cross the wasm/JS boundary
//! (`Uint8Array`/JS-object in, `Uint8Array`/JS-object out). No cryptographic
//! logic lives here.
//!
//! The module layout echoes upstream's: this `lib.rs` holds the entire public
//! `#[wasm_bindgen]` surface, organized into the same `kgen`/`ecap`/`dcap`
//! sections upstream uses for its `#[cfg(feature = ...)]` impls. Internal
//! plumbing lives in sibling modules that mirror upstream's:
//! - [`error`] — `sntrup761::Error` to `JsError` (upstream: `error.rs`)
//! - [`utils`] — JS-marshalling helpers (upstream: `utils.rs`)
//! - [`rng`] — host-entropy CSPRNG (upstream: `zx.rs`)
//! - [`consts`] — JS-facing size queries (no upstream analog; Rust exposes
//!   `pub const` directly)
//!
//! Functions are exported with camelCase JS names via `js_name`. Multi-valued
//! Rust returns (tuples like `(EncapsulationKey, DecapsulationKey)`) become JS
//! objects with named fields.
//!
//! [`sntrup761`]: https://github.com/mikelodder7/sntrup761

mod consts;
mod error;
mod rng;
mod utils;

use js_sys::{Object, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::error::to_js;
use crate::rng::fresh_rng;
use crate::utils::{js_pair, seed32};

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
    let sk = to_js(sntrup761::DecapsulationKey::try_from(secret_key))?;
    let public_key = sntrup761::EncapsulationKey::from(&sk);
    Ok(Uint8Array::from(public_key.as_ref()))
}

/// Generate a compressed secret key (32-byte seed) using host randomness.
#[wasm_bindgen(js_name = "generateCompressedSecretKey")]
pub fn generate_compressed_secret_key() -> Uint8Array {
    let compressed = sntrup761::CompressedDecapsulationKey::generate(fresh_rng());
    Uint8Array::from(compressed.as_ref())
}

/// Expand a compressed secret key into the full keypair.
///
/// Returns `{ publicKey, secretKey }`. Reconstructs the 1763-byte secret key
/// and 1158-byte public key from the 32-byte seed.
#[wasm_bindgen(js_name = "expandCompressedSecretKey")]
pub fn expand_compressed_secret_key(compressed_secret_key: &[u8]) -> Result<Object, JsError> {
    let compressed =
        to_js(sntrup761::CompressedDecapsulationKey::try_from(compressed_secret_key))?;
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
    let pk = to_js(sntrup761::EncapsulationKey::try_from(public_key))?;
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
    let pk = to_js(sntrup761::EncapsulationKey::try_from(public_key))?;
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
/// `secretKey` must be 1763 bytes, `ciphertext` must be 1039 bytes.
/// Returns the 32-byte `sharedSecret`. IND-CCA2 implicit rejection: always
/// returns a key, even on malformed input (pseudorandom on failure).
#[wasm_bindgen(js_name = "decapsulate")]
pub fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Uint8Array, JsError> {
    let sk = to_js(sntrup761::DecapsulationKey::try_from(secret_key))?;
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
    let compressed =
        to_js(sntrup761::CompressedDecapsulationKey::try_from(compressed_secret_key))?;
    let ct = to_js(sntrup761::Ciphertext::try_from(ciphertext))?;
    let shared_secret = compressed.decapsulate(&ct);
    Ok(Uint8Array::from(shared_secret.as_ref()))
}
