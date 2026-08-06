/**
 * sntrup761-wasm — Node.js entry (ESM native).
 *
 * The web glue's default `init()` uses `fetch`, which can't load `file://` URLs
 * in Node. Instead we read the wasm from disk synchronously and seed the web
 * glue via `initSync` at import time, then re-export the bindings. `init` is a
 * no-op so `await init()` stays portable across environments (browser/bundler
 * do a real async load; Node is already initialized here). Emitted by tsdown at
 * the `es2023` target — consumer bundlers can downlevel as needed.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
    initSync,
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
} from "./web/sntrup761_wasm.js";

const wasmPath = fileURLToPath(
    new URL("./web/sntrup761_wasm_bg.wasm", import.meta.url),
);
initSync({ module: readFileSync(wasmPath) });

/** No-op in Node: the wasm is initialized above at import time. */
const init = (): Promise<void> => Promise.resolve();

export {
    init as default,
    init,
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
