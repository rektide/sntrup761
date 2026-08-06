---
type: Design
title: sntrup761-wasm build pipeline & package layout
description: Plan for compiling the sntrup761 Rust crate to WebAssembly and publishing an npm package.
resource: .design/build-pipeline/init.glm52.md
tags: [wasm, npm, sntrup761, crypto]
status: draft
generated:
  by: human:rektide
  at: 2026-08-05T00:00:00Z
sources:
  - id: upstream-sntrup761
    resource: https://github.com/mikelodder7/sntrup761
    title: sntrup761 Rust crate (v0.4.0)
    author: mikelodder7
    last_modified: 2025-01-01
---

# sntrup761-wasm build pipeline

## Situation

`rektide/sntrup761-wasm` exposes the [`mikelodder7/sntrup761`](https://github.com/mikelodder7/sntrup761) Rust crate (Streamlined NTRU Prime 761, a post-quantum KEM) to JavaScript via WebAssembly, published to npm.

Upstream is **already wasm-ready**: `#![no_std]`, an explicit `js` feature wiring `getrandom/wasm_js`, and a documented `cargo build --target wasm32-unknown-unknown --features js` path. So this is a thin-wrapper project, not a port.

## Decisions (confirmed)

| Concern | Decision |
|---|---|
| Source acquisition | **Cargo git dep with pinned rev** `153b305`: `sntrup761 = { git = "...", rev = "153b305" }`. Frozen via `Cargo.lock`, fully jj-trackable. Switched from a git submodule after empirically confirming jj 0.40 drops submodule gitlinks on colocated export (`git ls-tree HEAD vendor` empty after `jj commit`). |
| wasm targets | **All three**: `--target web` (browsers/Deno/Bun), `--target bundler` (webpack/vite/rollup), `--target nodejs`. Emitted into `pkg/{web,bundler,nodejs}/`, routed via `package.json` conditional `exports`. |
| JS API shape | **Faithful/direct functional** — map each Rust op to a JS function over `Uint8Array`. No invented OOP layer; types are represented by their canonical serialized byte form. |
| Scope | **Full surface**, delivered in waves of commits. |

## Architecture

```mermaid
flowchart TD
  subgraph "source"
    GIT["sntrup761 @ rev 153b305<br/>(Cargo git dep, pinned in Cargo.lock)"]
  end
  subgraph "Rust shim"
    SHIM["crates/sntrup761-wasm<br/>src/lib.rs<br/>#[wasm_bindgen] fns"]
    SHIM -->|git dep + features<br/>kgen,ecap,dcap,js| GIT
  end
  subgraph "build pipeline"
    SCRIPT["scripts/build.ts"]
    SCRIPT --> WP1["wasm-pack build<br/>--target web"]
    SCRIPT --> WP2["wasm-pack build<br/>--target bundler"]
    SCRIPT --> WP3["wasm-pack build<br/>--target nodejs"]
    SCRIPT --> OPT["wasm-opt -Oz"]
    WP1 & WP2 & WP3 --> OPT
    OPT --> PKG["pkg/{web,bundler,nodejs}/"]
  end
  SHIM --> SCRIPT
  subgraph "TS wrapper = npm entry"
    INDEX["src/index.ts"]
    KEM["src/kem.ts"]
    CONST["src/constants.ts"]
    ERR["src/errors.ts"]
    INDEX --> KEM & CONST & ERR
    KEM -->|loads| PKG
  end
  TSDOWN["tsdown"] --> DIST["dist/"]
  INDEX & KEM & CONST & ERR --> TSDOWN
  subgraph "tests"
    VITEST["tests/*.test.ts"]
    KAT["tests/kat.json<br/>(copied from upstream)"]
    VITEST --> KAT
  end
  VITEST -.->|exercises| DIST
```

## Faithful API surface (Rust → JS)

Every Rust operation maps to a JS function. Types are `Uint8Array` of their canonical serialized form.

| Rust | JS function | Feature |
|---|---|---|
| `generate_key(rng)` | `generateKey() -> { publicKey, secretKey }` | kgen |
| `generate_key_from_seed(seed)` | `generateKeyFromSeed(seed) -> { publicKey, secretKey }` | kgen |
| `EncapsulationKey::encapsulate(rng)` | `encapsulate(publicKey) -> { ciphertext, sharedSecret }` | ecap |
| `EncapsulationKey::encapsulate_deterministic(seed)` | `encapsulateDeterministic(publicKey, seed) -> {...}` | ecap |
| `DecapsulationKey::decapsulate(ct)` | `decapsulate(secretKey, ciphertext) -> sharedSecret` | dcap |
| `CompressedDecapsulationKey::generate(rng)` | `generateCompressedSecretKey() -> compressedSecretKey` | kgen |
| `CompressedDecapsulationKey::expand()` | `expandCompressedSecretKey(csk) -> { publicKey, secretKey }` | kgen |
| `CompressedDecapsulationKey::decapsulate(ct)` | `decapsulateCompressed(csk, ct) -> sharedSecret` | kgen+dcap |
| `From<&DecapsulationKey> for EncapsulationKey` | `derivePublicKey(secretKey) -> publicKey` | — |

Constants: `PUBLIC_KEY_SIZE=1158`, `SECRET_KEY_SIZE=1763`, `CIPHERTEXT_SIZE=1039`, `SHARED_SECRET_SIZE=32`, `COMPRESSED_SECRET_KEY_SIZE=32`.

RNG strategy in the shim: each `(rng)`-taking op calls `rand_chacha::ChaCha20Rng::from_entropy()` internally (getrandom+`wasm_js` provides entropy on wasm32-unknown-unknown). The `*_deterministic` variants take the seed directly, as upstream does.

## Layout

```
sntrup761-wasm/
├── crates/sntrup761-wasm/         # Rust shim crate
│   ├── Cargo.toml                 # git dep sntrup761 @ rev 153b305
│   └── src/lib.rs
├── src/                           # TS wrapper = published npm entry
│   ├── index.ts
│   ├── kem.ts
│   ├── constants.ts
│   └── errors.ts
├── scripts/build.ts               # wasm-pack x3 + wasm-opt orchestration
├── tests/
│   ├── kat.json                   # copied from upstream
│   └── *.test.ts                  # vitest
├── pkg/                           # gitignored wasm-pack output
├── Cargo.toml                     # workspace root
└── package.json                   # conditional exports: browser/node/import/require
```

## Waves

1. **Foundation**: submodule, Cargo workspace, shim skeleton, prove `cargo build --target wasm32-unknown-unknown` works.
2. **Rust shim**: full `#[wasm_bindgen]` API surface, `wasm-pack build` green.
3. **Build pipeline**: `scripts/build.ts` (web/bundler/nodejs + wasm-opt), `pkg/` layout.
4. **TS wrapper**: `src/` files, conditional loader, tsdown emit, `package.json` exports.
5. **Tests**: vitest, KAT round-trips for every variant.
6. **Polish**: README, LICENSE attribution, npm publish config (`files`, `sideEffects`, etc.).

## Open risks

- **rand 0.10 thread RNG on wasm**: `rand::rng()` needs `std`. Mitigation: use `ChaCha20Rng::from_entropy()` in shim (works via getrandom `wasm_js`). Verify in wave 1.
- **Conditional exports + wasm URL resolution**: bundlers need different wasm-loading idioms than node/browser. The dual-build + exports approach is well-trodden but each bundler may need a small shim. Validate with vitest in browser+node matrix in wave 5.
- **Upstream `sha2` asm feature**: gated to x86/aarch64 only, so wasm gets pure-Rust sha2. No action, just noting.
