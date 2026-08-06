import { defineConfig } from "tsdown";

/**
 * Emit the Node ESM shim (src/node.ts -> pkg/node.js).
 *
 * The wasm-pack web glue and node builtins are kept external — we are not
 * bundling the generated glue, just emitting our shim as modern ESM that
 * imports it. Target `es2023` ships advanced output; consumer bundlers can
 * downlevel for older runtimes.
 */
export default defineConfig({
    entry: ["src/node.ts"],
    outDir: "pkg",
    format: ["esm"],
    target: "es2023",
    platform: "node",
    sourcemap: false,
    clean: false,
    // pkg/ gets `"type": "module"` from the assemble step, so emit `.js` (ESM in
    // that context) rather than tsdown's default `.mjs`, matching the rest of
    // the package.
    outExtensions: () => ({ js: ".js" }),
    external: ["node:fs", "node:url", /^\.\/web\//],
});
