use js_sys::Uint8Array;
use sntrup761::rand::SeedableRng;
use sntrup761::rand_chacha::ChaCha20Rng;
use std::format;
use wasm_bindgen::prelude::*;

/// A generated keypair represented by its canonical byte encodings.
///
/// Call the generated `free()` method after extracting the arrays when
/// deterministic resource release is required.
#[wasm_bindgen]
pub struct WasmKeyPair {
    public_key: Uint8Array,
    secret_key: Uint8Array,
}

#[wasm_bindgen]
impl WasmKeyPair {
    /// Encapsulation (public) key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Uint8Array {
        self.public_key.clone()
    }

    /// Decapsulation (secret) key.
    #[wasm_bindgen(getter, js_name = secretKey)]
    pub fn secret_key(&self) -> Uint8Array {
        self.secret_key.clone()
    }
}

impl From<sntrup761::KeyPair> for WasmKeyPair {
    fn from(pair: sntrup761::KeyPair) -> Self {
        Self {
            public_key: Uint8Array::from(pair.encapsulation_key.as_ref()),
            secret_key: Uint8Array::from(pair.decapsulation_key.as_ref()),
        }
    }
}

/// An encapsulation represented by its canonical byte encodings.
///
/// Call the generated `free()` method after extracting the arrays when
/// deterministic resource release is required.
#[wasm_bindgen]
pub struct WasmEncapsulation {
    ciphertext: Uint8Array,
    shared_secret: Uint8Array,
}

#[wasm_bindgen]
impl WasmEncapsulation {
    /// Ciphertext for the recipient.
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Uint8Array {
        self.ciphertext.clone()
    }

    /// Shared secret established with the recipient.
    #[wasm_bindgen(getter, js_name = sharedSecret)]
    pub fn shared_secret(&self) -> Uint8Array {
        self.shared_secret.clone()
    }
}

impl From<sntrup761::Encapsulation> for WasmEncapsulation {
    fn from(encapsulation: sntrup761::Encapsulation) -> Self {
        Self {
            ciphertext: Uint8Array::from(encapsulation.ciphertext.as_ref()),
            shared_secret: Uint8Array::from(encapsulation.shared_secret.as_ref()),
        }
    }
}

/// Build a fresh CSPRNG seeded from the host's entropy source.
///
/// On `wasm32-unknown-unknown`, `getrandom::fill` routes through the `wasm_js`
/// feature to `crypto.getRandomValues` (browser) or `require("crypto")` (Node),
/// courtesy of the adapter crate's `getrandom` configuration.
pub(crate) fn fresh_rng() -> Result<ChaCha20Rng, JsError> {
    let mut seed = [0u8; sntrup761::SEED_SIZE];
    to_js(getrandom::fill(&mut seed))?;
    Ok(ChaCha20Rng::from_seed(seed))
}

/// Convert a fallible result into a JS-throwable [`JsError`].
pub(crate) fn to_js<T, E: core::fmt::Display>(res: Result<T, E>) -> Result<T, JsError> {
    res.map_err(|e| JsError::new(&format!("{e}")))
}

/// Interpret `seed` as a 32-byte fixed array.
pub(crate) fn seed32(seed: &[u8]) -> Result<[u8; sntrup761::SEED_SIZE], JsError> {
    seed.try_into()
        .map_err(|_| JsError::new("seed must be exactly 32 bytes"))
}
