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
import { rm } from "node:fs/promises";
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

  process.stdout.write("\n=== build complete: pkg/{web,bundler,nodejs}/ ===\n");
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
