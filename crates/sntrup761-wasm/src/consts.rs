//! Byte-size queries for the sntrup761 KEM.
//!
//! Values are read from `sntrup761`'s own constants rather than duplicated, so
//! the shim tracks any upstream change automatically. Exposed as a single
//! `sizes()` function returning a JS object, since wasm-bindgen cannot export
//! `const` items directly.

use js_sys::{Number, Object, Reflect};
use wasm_bindgen::prelude::*;

/// Compressed decapsulation key size in bytes (the 32-byte seed form).
const COMPRESSED_SECRET_KEY_SIZE: usize = 32;

/// Return all byte sizes relevant to the KEM.
///
/// Fields are byte lengths: `publicKey` (1158), `secretKey` (1763),
/// `ciphertext` (1039), `sharedSecret` (32), `compressedSecretKey` (32).
/// Values are read from `sntrup761`'s own constants rather than duplicated.
#[wasm_bindgen(js_name = "sizes")]
pub fn sizes() -> Object {
    let obj = Object::new();
    let set = |name: &str, value: usize| {
        Reflect::set(&obj, &name.into(), &Number::from(value as f64)).unwrap();
    };
    set("publicKey", sntrup761::PUBLIC_KEY_SIZE);
    set("secretKey", sntrup761::SECRET_KEY_SIZE);
    set("ciphertext", sntrup761::CIPHERTEXT_SIZE);
    set("sharedSecret", sntrup761::SHARED_SECRET_SIZE);
    set("compressedSecretKey", COMPRESSED_SECRET_KEY_SIZE);
    obj
}
