//! WebAssembly bindings for the [`sntrup761`] post-quantum key encapsulation mechanism.
//!
//! This crate is a thin forwarding layer: every function delegates to [`sntrup761`]
//! and performs only the marshalling required to cross the wasm/JS boundary
//! (`Uint8Array`/JS-object in, `Uint8Array`/JS-object out). No cryptographic
//! logic lives here.
//!
//! The module layout riffs on upstream's `kgen`/`ecap`/`dcap` feature split:
//! - [`keygen`] — keypair generation (random, from-seed, compressed) and
//!   public-key derivation
//! - [`encaps`] — encapsulation (random, deterministic)
//! - [`decaps`] — decapsulation (full and compressed secret keys)
//! - [`consts`] — byte-size queries
//! - [`rng`] / [`marshal`] — host-RNG and JS-marshalling helpers
//!
//! Functions are exported with camelCase JS names via `js_name` so the
//! wasm-bindgen output is directly usable. Multi-valued Rust returns
//! (tuples like `(EncapsulationKey, DecapsulationKey)`) are translated to
//! JS objects with named fields matching the key role.
//!
//! [`sntrup761`]: https://github.com/mikelodder7/sntrup761

mod consts;
mod decaps;
mod encaps;
mod keygen;
mod marshal;
mod rng;
