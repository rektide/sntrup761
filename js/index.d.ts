/**
 * sntrup761 — typed declarations for the JS-facing API.
 *
 * Runtime is ESM native: a wasm-bindgen `web` target (browsers/Deno/Bun/modern
 * bundlers) plus a `bundler` target, with a tiny `node.js` shim that seeds the
 * web glue from `node:fs` for Node. No CommonJS ships. `package.json`
 * conditional `exports` route each environment to the right entry. This
 * declaration file types the common surface shared by all entries; it overrides
 * the generated `.d.ts` (which types tuple returns as bare `object`).
 *
 * The function names mirror the upstream Rust API, translated to camelCase:
 * upstream `generate_key` → `generateKey`, `EncapsulationKey::encapsulate` →
 * `encapsulate(publicKey)`, etc. Types are represented by their canonical
 * serialized byte form (`Uint8Array`), and tuple returns become objects with
 * named fields matching the key role.
 */

// ---------------------------------------------------------------------------
// Types (mirror upstream's public structs by their byte-serialized form)
// ---------------------------------------------------------------------------

/** Byte sizes for every KEM artifact, as returned by {@link sizes}. */
export interface Sizes {
	/** Encapsulation (public) key: 1158 bytes. */
	readonly publicKey: number;
	/** Decapsulation (secret) key: 1763 bytes. */
	readonly secretKey: number;
	/** Ciphertext: 1039 bytes. */
	readonly ciphertext: number;
	/** Shared secret: 32 bytes. */
	readonly sharedSecret: number;
	/** Compressed secret key (32-byte seed). */
	readonly compressedSecretKey: number;
}

/** Keypair, as returned by {@link generateKey} and friends. */
export interface KeyPair {
	readonly publicKey: Uint8Array;
	readonly secretKey: Uint8Array;
}

/** Encapsulation result, as returned by {@link encapsulate} and friends. */
export interface Encapsulated {
	readonly ciphertext: Uint8Array;
	readonly sharedSecret: Uint8Array;
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

export type InitInput =
	| RequestInfo
	| URL
	| Response
	| BufferSource
	| WebAssembly.Module;
export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Load and instantiate the wasm module.
 *
 * Must be awaited before any function below is called; calls before init will
 * throw. Idempotent: repeated calls return immediately once loaded. With no
 * argument, the wasm is resolved relative to this module's URL.
 *
 * @example
 * ```ts
 * import init, { generateKey } from "sntrup761";
 * await init();
 * const { publicKey } = generateKey();
 * ```
 */
export default function init(
	module_or_path?: InitInput | { module_or_path: InitInput },
): Promise<unknown>;

/** Synchronous instantiation from a precompiled `WebAssembly.Module` or bytes. */
export function initSync(
	module: SyncInitInput | { module: SyncInitInput },
): unknown;

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

/** Return all byte sizes relevant to the KEM (see {@link Sizes}). */
export function sizes(): Sizes;

// ---------------------------------------------------------------------------
// Key generation (kgen)
// ---------------------------------------------------------------------------

/** Generate a keypair using host-provided randomness. */
export function generateKey(): KeyPair;

// ---------------------------------------------------------------------------
// Encapsulation (ecap)
// ---------------------------------------------------------------------------

/**
 * Encapsulate a public key using host-provided randomness.
 * @throws if `publicKey` is not exactly 1158 bytes.
 */
export function encapsulate(publicKey: Uint8Array): Encapsulated;

// ---------------------------------------------------------------------------
// Decapsulation (dcap)
// ---------------------------------------------------------------------------

/**
 * Decapsulate a ciphertext with a secret key. IND-CCA2 implicit rejection:
 * always returns a 32-byte key, even on malformed input (pseudorandom on
 * failure).
 * @throws if inputs are not their exact expected sizes.
 */
export function decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array;
