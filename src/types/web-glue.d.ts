/**
 * Ambient shape of the wasm-pack-generated web glue (`pkg/web/sntrup761_wasm.js`),
 * so `src/node.ts` typechecks before the build runs. The real `.d.ts` is
 * generated alongside the glue by wasm-bindgen; this mirrors the runtime surface
 * (tuple returns are typed `object` here, matching the generated declarations).
 */
declare module "*/web/sntrup761_wasm.js" {
    export function initSync(module: { module: BufferSource | WebAssembly.Module }): unknown;
    export function sizes(): object;
    export function generateKey(): object;
    export function generateKeyFromSeed(seed: Uint8Array): object;
    export function derivePublicKey(secretKey: Uint8Array): Uint8Array;
    export function generateCompressedSecretKey(): Uint8Array;
    export function expandCompressedSecretKey(compressedSecretKey: Uint8Array): object;
    export function encapsulate(publicKey: Uint8Array): object;
    export function encapsulateDeterministic(publicKey: Uint8Array, seed: Uint8Array): object;
    export function decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array;
    export function decapsulateCompressed(
        compressedSecretKey: Uint8Array,
        ciphertext: Uint8Array,
    ): Uint8Array;
}
