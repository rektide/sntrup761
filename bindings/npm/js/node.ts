/**
 * sntrup761 — Node.js entry (ESM native).
 *
 * The web glue's default `init()` uses `fetch`, which can't load `file://` URLs
 * in Node. Instead we read the wasm asynchronously from disk and seed the web
 * glue via `initSync` after the read completes, then re-export the bindings.
 * Top-level await ensures imports resolve only after initialization. `init` is
 * a no-op so `await init()` stays portable across environments (browser/bundler
 * do a real async load; Node is already initialized here). Emitted by tsdown at
 * the `es2023` target — consumer bundlers can downlevel as needed.
 */
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import {
	initSync,
	WasmEncapsulation,
	WasmKeyPair,
	sizes,
	generateKey,
	generateKeyFromSeed,
	derivePublicKey,
	generateCompressedSecretKey,
	expandCompressedSecretKey,
	encapsulate,
	encapsulateDeterministic,
	decapsulate,
	decapsulateCompressed,
} from "./web/sntrup761.js";

const wasmPath = fileURLToPath(new URL("./web/sntrup761_bg.wasm", import.meta.url));
initSync({ module: await readFile(wasmPath) });

/** No-op in Node: the wasm is initialized above at import time. */
const init = (): Promise<void> => Promise.resolve();

export {
	init as default,
	init,
	WasmEncapsulation,
	WasmKeyPair,
	sizes,
	generateKey,
	generateKeyFromSeed,
	derivePublicKey,
	generateCompressedSecretKey,
	expandCompressedSecretKey,
	encapsulate,
	encapsulateDeterministic,
	decapsulate,
	decapsulateCompressed,
};
