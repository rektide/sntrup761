#!/usr/bin/env node
/**
 * Build the sntrup761-wasm crate for all three consumer targets.
 *
 * wasm-pack produces a different JS glue per `--target` (the .wasm binary
 * itself is identical across targets; only the loader differs):
 *   - web     : ES module, streaming fetch (browsers, Deno, Bun)
 *   - bundler : ES module, import.meta.url (webpack/vite/rollup)
 *   - nodejs  : CommonJS, fs.readFileSync (Node)
 *
 * Output lands in pkg/<target>/. Run via `node scripts/build.ts`.
 */
import { spawn } from "node:child_process";
import { copyFile, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const crateDir = resolve(root, "crates", "sntrup761-wasm");
const pkgDir = resolve(root, "pkg");

const targets = ["web", "bundler", "nodejs"] as const;

/** Spawn a child process, inheriting stdio, resolving on clean exit. */
function run(cmd: string, args: string[], cwd = root): Promise<void> {
  return new Promise((execResolve, execReject) => {
    const proc = spawn(cmd, args, { stdio: "inherit", cwd });
    proc.on("error", execReject);
    proc.on("close", (code) => {
      if (code === 0) execResolve();
      else execReject(new Error(`${cmd} ${args.join(" ")} exited with ${code}`));
    });
  });
}

/**
 * Assemble the publishable package at `pkg/`: a top-level `package.json` with
 * conditional exports routing browser/node/bundler to their glue, plus the
 * shared typed declarations. The per-target `package.json` files wasm-pack
 * emits are removed (they describe standalone single-target packages).
 */
async function assemble(): Promise<void> {
  const rootPkg = JSON.parse(
    await readFile(resolve(root, "package.json"), "utf8"),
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
    main: "./nodejs/sntrup761_wasm.js",
    module: "./bundler/sntrup761_wasm.js",
    browser: "./web/sntrup761_wasm.js",
    types: "./index.d.ts",
    exports: {
      ".": {
        types: "./index.d.ts",
        browser: "./web/sntrup761_wasm.js",
        node: "./nodejs/sntrup761_wasm.js",
        import: "./bundler/sntrup761_wasm.js",
        default: "./web/sntrup761_wasm.js",
      },
    },
    files: ["web", "bundler", "nodejs", "index.d.ts", "LICENSE-MIT", "LICENSE-APACHE"],
  };
  await writeFile(resolve(pkgDir, "package.json"), `${JSON.stringify(publishable, null, 2)}\n`);
  await copyFile(resolve(root, "src", "index.d.ts"), resolve(pkgDir, "index.d.ts"));
  // Carry the dual LICENSE into the published package (we redistribute upstream's
  // compiled code, so its MIT/Apache attribution must travel with the wasm).
  await Promise.all(
    ["LICENSE-MIT", "LICENSE-APACHE"].map((l) =>
      copyFile(resolve(root, l), resolve(pkgDir, l)),
    ),
  );
  // The top-level package.json is `"type": "module"`, which is correct for the
  // web/bundler ESM glue but breaks the nodejs CommonJS glue (`exports.X = ...`).
  // Override the module type per directory: nodejs is CommonJS; web/bundler
  // inherit the top-level ESM setting, so just drop their wasm-pack package.jsons.
  // Also strip the per-target `.gitignore` (`*`) wasm-pack writes — npm pack
  // honors nested .gitignore files and would otherwise exclude the wasm itself.
  await writeFile(resolve(pkgDir, "nodejs", "package.json"), `{"type":"commonjs"}\n`);
  await Promise.all(
    targets.flatMap((t) => [
      rm(resolve(pkgDir, t, "package.json"), { force: true }),
      rm(resolve(pkgDir, t, ".gitignore"), { force: true }),
    ]),
  );
  process.stdout.write("assembled pkg/package.json + pkg/index.d.ts\n");
}

async function main(): Promise<void> {
  process.stdout.write("cleaning pkg/\n");
  await rm(pkgDir, { recursive: true, force: true });

  for (const target of targets) {
    process.stdout.write(`\n=== wasm-pack build --target ${target} ===\n`);
    await run("wasm-pack", [
      "build",
      crateDir,
      "--target",
      target,
      "--out-dir",
      resolve(pkgDir, target),
    ]);
  }

  process.stdout.write("\n=== assembling publishable package ===\n");
  await assemble();

  process.stdout.write("\n=== build complete: pkg/{web,bundler,nodejs}/ + unified package.json ===\n");
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
