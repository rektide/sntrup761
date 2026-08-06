//! Error conversion, mirroring upstream's `error.rs`.
//!
//! Upstream's `error.rs` defines the `sntrup761::Error` enum. The shim doesn't
//! define its own error type — it adapts upstream's (and any `Display` error)
//! into a `wasm_bindgen::JsError` so failures cross the JS boundary as thrown
//! exceptions. Centralizing this removes the repeated
//! `.map_err(|e| JsError::new(&e.to_string()))` at every call site.

use wasm_bindgen::JsError;

/// Convert a fallible result into a JS-throwable `JsError`.
pub(crate) fn to_js<T, E: core::fmt::Display>(res: Result<T, E>) -> Result<T, JsError> {
    res.map_err(|e| JsError::new(&e.to_string()))
}
