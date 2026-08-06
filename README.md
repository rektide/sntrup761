# sntrup761-wasm

[Streamlined NTRU Prime 761][sntrup761] — a post-quantum key encapsulation mechanism (KEM) — compiled from the [`mikelodder7/sntrup761`][upstream] Rust crate to WebAssembly, with typed JavaScript bindings.

This package exposes the same KEM surface upstream does: key generation, encapsulation, and decapsulation (plus deterministic and compressed-key variants), translated faithfully to idiomatic JavaScript. The Rust crate is consumed unmodified via a pinned git dependency; nothing about its cryptography is reimplemented here.

## Install

```
pnpm add sntrup761-wasm
```

The package is **ESM native** (no CommonJS): a wasm-bindgen `web` target (browsers, Deno, Bun, modern bundlers) and `bundler` target (webpack/vite/rollup), plus a tiny `node.js` shim emitted from TypeScript via tsdown that reads the wasm from `node:fs`. `package.json` conditional `exports` route your environment to the right entry automatically.

## Usage

The same pattern works in every environment — `await init()` once, then call functions:

```ts
import init, { generateKey, encapsulate, decapsulate } from "sntrup761-wasm";

await init();
const { publicKey, secretKey } = generateKey();
const { ciphertext, sharedSecret } = encapsulate(publicKey);
const received = decapsulate(secretKey, ciphertext);
// sharedSecret === received
```

Under the hood, the package is **ESM native — no CommonJS**. It ships a wasm-bindgen `web` target (browsers, Deno, Bun, modern bundlers — `fetch`-based) and a `bundler` target (webpack/vite/rollup — `import.meta.url`-based), plus a tiny `node.js` shim that reads the wasm from `node:fs` and seeds the web glue's `initSync` (Node's `fetch` can't load `file://` URLs, and we refuse to ship CJS). `package.json` conditional `exports` route your environment to the right entry:

- **Browser / Bundler**: `init()` fetches and instantiates the wasm asynchronously. It must complete before the first call.
- **Node**: the `node.js` shim reads and compiles the wasm synchronously at import time (so functions are usable immediately), and `init()` is a no-op. It exists purely so the `await init()` line above is portable — you don't have to branch your code by environment.

`init()` is idempotent in all targets.

## API

All inputs and outputs are `Uint8Array`. Types are the canonical serialized byte form. Tuple returns (e.g. a keypair) become objects with named fields. Function names mirror the upstream Rust API in camelCase.

### Sizes

```ts
sizes(): Sizes
```

Returns `{ publicKey, secretKey, ciphertext, sharedSecret, compressedSecretKey }` in bytes:

| Type                  | Bytes |
|-----------------------|------:|
| Public key            |  1158 |
| Secret key            |  1763 |
| Ciphertext            |  1039 |
| Shared secret         |    32 |
| Compressed secret key |    32 |

### Key generation (`kgen`)

```ts
generateKey(): { publicKey, secretKey }
generateKeyFromSeed(seed: Uint8Array(32)): { publicKey, secretKey }
derivePublicKey(secretKey): Uint8Array           // pk embedded in the sk
generateCompressedSecretKey(): Uint8Array(32)    // 32-byte seed
expandCompressedSecretKey(compressedSecretKey): { publicKey, secretKey }
```

`generateKeyFromSeed` is deterministic: the same seed always yields the same keypair. `generateCompressedSecretKey` produces a 32-byte seed that `expandCompressedSecretKey` reconstructs the full keypair from.

### Encapsulation (`ecap`)

```ts
encapsulate(publicKey): { ciphertext, sharedSecret }
encapsulateDeterministic(publicKey, seed: Uint8Array(32)): { ciphertext, sharedSecret }
```

### Decapsulation (`dcap`)

```ts
decapsulate(secretKey, ciphertext): Uint8Array(32)
decapsulateCompressed(compressedSecretKey, ciphertext): Uint8Array(32)
```

Decapsulation is IND-CCA2 secure with implicit rejection: it always returns a 32-byte key, even on malformed input — on failure the key is pseudorandom and indistinguishable from a valid one. To decapsulate multiple ciphertexts with a compressed key, call `expandCompressedSecretKey` once then `decapsulate` for each (cheaper than re-expanding per call).

## Build from source

Requires Rust, [wasm-pack][wasm-pack], and the `wasm32-unknown-unknown` target.

```
pnpm build        # wasm-pack (web+bundler) + tsdown (node.js) + assemble into pkg/
pnpm typecheck    # tsgo (TypeScript 7) on src/ + tests
pnpm test         # vitest (builds pkg/ if needed, then runs the suite)
```

The Rust shim lives in [`crates/sntrup761-wasm/`](./crates/sntrup761-wasm/); its module layout mirrors upstream's (`lib.rs` for the public surface, `error.rs` / `utils.rs` / `rng.rs` for internal plumbing). The build script is [`scripts/build.ts`](./scripts/build.ts).

## Testing

The suite mirrors upstream's `tests/mod.rs`: IETF draft KAT decapsulation vectors plus round-trip, implicit-rejection, wrong-key, deterministic, and compressed-key property tests. Run with `pnpm test`.

## License

Licensed under either of [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option — matching the upstream crate, whose compiled code this package redistributes.

The upstream `sntrup761` crate is © Michael Lodder. The algorithm was authored by Daniel J. Bernstein, Chitchanok Chuengsatiansup, Tanja Lange, and Christine van Vredendaal.

## Security warning

This is **not audited**. Per upstream: this implementation has not undergone security auditing, and while care has been taken, no guarantees can be made for correctness or constant-time behavior. Use at your own risk. See upstream's [warnings](https://ntruprime.cr.yp.to/warnings.html) regarding NTRU Prime and lattice-based encryption more broadly.

[sntrup761]: https://ntruprime.cr.yp.to/
[upstream]: https://github.com/mikelodder7/sntrup761
[wasm-pack]: https://rustwasm.github.io/wasm-pack/
