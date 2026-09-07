/**
 * sntrup761 — typed declarations for the JS-facing API.
 *
 * Runtime is ESM native: a wasm-bindgen `web` target (browsers/Deno/Bun/modern
 * bundlers) plus a `bundler` target, with a tiny `node.js` shim that seeds the
 * web glue from `node:fs` for Node. No CommonJS ships. `package.json`
 * conditional `exports` route each environment to the right entry. This
 * declaration file types the common surface shared by all entries.
 *
 * The function names mirror the upstream Rust API, translated to camelCase:
 * upstream `generate_key` → `generateKey`, `EncapsulationKey::encapsulate` →
 * `encapsulate(publicKey)`, etc. Types are represented by their canonical
 * serialized byte form (`Uint8Array`), and multi-valued operations return
 * generated records with named fields matching the key role.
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

/**
 * Generated keypair backed by a wasm-bindgen result record.
 * Call `free()` after extracting its arrays for deterministic resource release.
 */
export class WasmKeyPair {
	private constructor();
	readonly publicKey: Uint8Array;
	readonly secretKey: Uint8Array;
	free(): void;
	[Symbol.dispose](): void;
}

/**
 * Generated encapsulation result backed by a wasm-bindgen result record.
 * Call `free()` after extracting its arrays for deterministic resource release.
 */
export class WasmEncapsulation {
	private constructor();
	readonly ciphertext: Uint8Array;
	readonly sharedSecret: Uint8Array;
	free(): void;
	[Symbol.dispose](): void;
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
 * const keyPair = generateKey();
 * const { publicKey } = keyPair;
 * keyPair.free();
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
export function generateKey(): WasmKeyPair;

/**
 * Deterministically generate a keypair from a 32-byte seed. The same seed
 * always yields the same keypair.
 */
export function generateKeyFromSeed(seed: Uint8Array): WasmKeyPair;

/**
 * Derive the public key embedded in a full secret key, without exposing any
 * secret material. (Upstream: `impl From<&DecapsulationKey> for EncapsulationKey`.)
 */
export function derivePublicKey(secretKey: Uint8Array): Uint8Array;

/** Generate a compressed secret key (32-byte seed) using host randomness. */
export function generateCompressedSecretKey(): Uint8Array;

/** Expand a compressed secret key into the full keypair. */
export function expandCompressedSecretKey(compressedSecretKey: Uint8Array): WasmKeyPair;

// ---------------------------------------------------------------------------
// Encapsulation (ecap)
// ---------------------------------------------------------------------------

/**
 * Encapsulate a public key using host-provided randomness.
 * @throws if `publicKey` is not exactly 1158 bytes.
 */
export function encapsulate(publicKey: Uint8Array): WasmEncapsulation;

/**
 * Deterministically encapsulate from a 32-byte seed. The same `publicKey` and
 * `seed` always produce the same ciphertext and shared secret.
 */
export function encapsulateDeterministic(
	publicKey: Uint8Array,
	seed: Uint8Array,
): WasmEncapsulation;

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

/**
 * Decapsulate using a compressed secret key. Expands the full key internally
 * and decapsulates in one step. To decapsulate multiple ciphertexts with the
 * same compressed key, prefer {@link expandCompressedSecretKey} once then
 * {@link decapsulate} for each.
 */
export function decapsulateCompressed(
	compressedSecretKey: Uint8Array,
	ciphertext: Uint8Array,
): Uint8Array;
