# sntrup761-wasm Rust bindings

This crate is the WebAssembly boundary for the upstream
[`sntrup761`](https://github.com/mikelodder7/sntrup761) Rust crate. It exposes
key generation, encapsulation, and decapsulation to JavaScript through
`wasm-bindgen`.

The bindings accept and return serialized keys, ciphertexts, seeds, and shared
secrets as byte arrays. Returned pairs use JavaScript objects with named fields.
Cryptographic operations remain in upstream `sntrup761`; this crate only
provides randomness, input validation, error conversion, and JS marshalling.

Build all supported package targets from the repository root:

```sh
pnpm build
```

See the [project README](../../README.md) for the JavaScript API and usage.
