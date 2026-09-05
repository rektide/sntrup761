#!/usr/bin/env node
/**
 * Build the sntrup761 wasm bindings — ESM native, no CommonJS.
 *
 * The `#[wasm_bindgen]` wrappers live in the dedicated adapter crate at
 * `bindings/wasm`. wasm-pack produces ESM glue per `--target` (the .wasm
 * binary is identical across targets; only the loader differs):
 *   - web     : ES module, streaming fetch (browsers, Deno, Bun, modern bundlers)
 *   - bundler : ES module, import.meta.url (webpack/vite/rollup)
 *
 * Node can't use the web glue's `fetch` (it can't load `file://` URLs), and we
 * refuse to ship CommonJS. So `js/node.ts` is a tiny ESM shim that reads the
 * wasm from disk via `node:fs` and seeds the web glue's `initSync` — that, not
 * a wasm-pack `--target nodejs` (CJS) build, is what the `node` export resolves to.
 *
 * Output lands in pkg/. Run via `node scripts/build.ts`.
 */
import { spawn } from "node:child_process";
import { copyFile, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const npmRoot = resolve(here, "..");
const repoRoot = resolve(npmRoot, "../..");
const crateDir = resolve(repoRoot, "bindings", "wasm");
const pkgDir = resolve(npmRoot, "pkg");

/** wasm-pack ESM targets. No `nodejs` (CJS) target — Node gets js/node.ts. */
const targets = ["web", "bundler"] as const;

/** Spawn a child process, inheriting stdio, resolving on clean exit. */
function run(
	cmd: string,
	args: string[] = [],
	cwd = npmRoot,
	env = process.env,
): Promise<void> {
	return new Promise((execResolve, execReject) => {
		const proc = spawn(cmd, args, { stdio: "inherit", cwd, env });
		proc.on("error", execReject);
		proc.on("close", (code) => {
			if (code === 0) execResolve();
			else execReject(new Error(`${cmd} ${args.join(" ")} exited with ${code}`));
		});
	});
}

/**
 * Assemble the publishable package at `pkg/`: a top-level `package.json`
 * (`"type": "module"`) with conditional exports routing node/browser/import to
 * the right ESM entry, plus the shared typed declarations and the dual LICENSE.
 */
async function assemble(): Promise<void> {
	const rootPkg = JSON.parse(
		await readFile(resolve(npmRoot, "package.json"), "utf8"),
	) as Record<string, unknown>;
	const publishable = {
		name: rootPkg.name,
		version: rootPkg.version,
		description: rootPkg.description,
		keywords: rootPkg.keywords,
		author: rootPkg.author,
		license: rootPkg.license,
		homepage: rootPkg.homepage,
		repository: rootPkg.repository,
		bugs: rootPkg.bugs,
		type: "module",
		sideEffects: false,
		publishConfig: { access: "public" },
		// Legacy fields for resolvers that ignore `exports`.
		main: "./node.js",
		module: "./bundler/sntrup761.js",
		browser: "./web/sntrup761.js",
		types: "./index.d.ts",
		exports: {
			".": {
				types: "./index.d.ts",
				node: "./node.js",
				browser: "./web/sntrup761.js",
				import: "./bundler/sntrup761.js",
				default: "./web/sntrup761.js",
			},
		},
		files: [
			"web",
			"bundler",
			"node.js",
			"index.d.ts",
			"LICENSE-MIT",
			"LICENSE-APACHE",
		],
	};
	await writeFile(
		resolve(pkgDir, "package.json"),
		`${JSON.stringify(publishable, null, 2)}\n`,
	);
	// Top-level ESM assets sourced from js/. (node.js is emitted by tsdown.)
	await copyFile(
		resolve(npmRoot, "js", "index.d.ts"),
		resolve(pkgDir, "index.d.ts"),
	);
	// Dual LICENSE travels with the redistributed wasm.
	await Promise.all(
		["LICENSE-MIT", "LICENSE-APACHE"].map((l) =>
			copyFile(resolve(repoRoot, l), resolve(pkgDir, l)),
		),
	);
	// Strip the per-target `*` .gitignore wasm-pack writes (npm pack honors nested
	// .gitignore and would otherwise exclude the wasm itself) and the per-target
	// package.jsons (web/bundler inherit the top-level `"type": "module"`).
	await Promise.all(
		targets.flatMap((t) => [
			rm(resolve(pkgDir, t, ".gitignore"), { force: true }),
			rm(resolve(pkgDir, t, "package.json"), { force: true }),
		]),
	);
	process.stdout.write("assembled pkg/ (ESM native: web + bundler + node.js)\n");
}

async function main(): Promise<void> {
	process.stdout.write("cleaning pkg/\n");
	await rm(pkgDir, { recursive: true, force: true });

	for (const target of targets) {
		process.stdout.write(`\n=== wasm-pack build --target ${target} ===\n`);
		// wasm-pack flags (-d, --target) MUST precede cargo passthrough args
		// (--features): the trailing variadic EXTRA_OPTIONS greedily captures
		// everything once it starts, which would swallow --out-dir into cargo.
		await run(
			"wasm-pack",
			[
				"build",
				crateDir,
				"--target",
				target,
				"-d",
				resolve(pkgDir, target),
			],
			npmRoot,
			// The core crate enables host-native codegen for native development.
			// Clear that repository setting so wasm32 keeps its default features.
			{ ...process.env, RUSTFLAGS: "" },
		);
	}

	// Emit the Node ESM shim (js/node.ts) via tsdown at the es2023 target. The
	// web glue + node builtins stay external — this emits a thin modern ESM file.
	process.stdout.write("\n=== tsdown (js/node.ts -> pkg/node.js) ===\n");
	await run(resolve(npmRoot, "node_modules", ".bin", "tsdown"));

	process.stdout.write("\n=== assembling publishable package ===\n");
	await assemble();

	process.stdout.write("\n=== build complete: pkg/ (ESM native, no CommonJS) ===\n");
}

main().catch((err: unknown) => {
	console.error(err);
	process.exit(1);
});
