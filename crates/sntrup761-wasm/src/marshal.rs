//! JS-marshalling helpers: building JS objects from Rust byte slices and
//! validating fixed-size inputs.

use js_sys::{Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

/// Build a JS object with two named `Uint8Array` fields. Used to faithfully
/// translate Rust tuple returns (e.g. `(EncapsulationKey, DecapsulationKey)`)
/// into named JS values without inventing a wrapper class.
pub(crate) fn js_pair(name_a: &str, a: &[u8], name_b: &str, b: &[u8]) -> Object {
    let obj = Object::new();
    Reflect::set(&obj, &name_a.into(), &Uint8Array::from(a)).unwrap();
    Reflect::set(&obj, &name_b.into(), &Uint8Array::from(b)).unwrap();
    obj
}

/// Interpret `seed` as a 32-byte fixed array.
pub(crate) fn seed32(seed: &[u8]) -> Result<[u8; 32], JsError> {
    seed.try_into()
        .map_err(|_| JsError::new("seed must be exactly 32 bytes"))
}
