//! WebAssembly/JS bindings for the sntrup761 KEM.
//!
//! This module is a thin marshalling layer: every function delegates to the
//! core crate's crypto API ([`sntrup761::generate_key`],
//! [`sntrup761::EncapsulationKey::encapsulate`],
//! [`DecapsulationKey::decapsulate`]) and performs only the boundary work
//! required to cross the wasm/JS boundary — `&[u8]` ↔ `Uint8Array` in,
//! `Uint8Array`/generated result record out. No cryptographic logic lives here.
//!
//! Functions are exported with camelCase JS names via `js_name`. Multi-valued
//! operations convert the core crate's named results into generated JS records.
//!
//! Build through `bindings/npm/scripts/build.ts`, which prevents the core
//! crate's native-only rustflags from leaking into the wasm32 target.

mod convert;
mod decapsulation;
mod encapsulation;
mod keys;

use js_sys::{Number, Object, Reflect};
use wasm_bindgen::prelude::*;

pub use decapsulation::{decapsulate, decapsulate_compressed};
pub use encapsulation::{encapsulate, encapsulate_deterministic};
pub use convert::{WasmEncapsulation, WasmKeyPair};
pub use keys::{
    derive_public_key, expand_compressed_secret_key, generate_compressed_secret_key, generate_key,
    generate_key_from_seed,
};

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
    set(
        "compressedSecretKey",
        sntrup761::COMPRESSED_SECRET_KEY_SIZE,
    );
    obj
}
