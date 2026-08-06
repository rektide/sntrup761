import { existsSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const pkgWasm = resolve(root, "pkg", "nodejs", "sntrup761_wasm_bg.wasm");

/** Build the wasm package if the glue is missing, so `vitest run` just works. */
export default function setup(): Promise<void> {
  if (existsSync(pkgWasm)) return Promise.resolve();
  process.stdout.write("pkg/ missing — building via scripts/build.ts\n");
  return new Promise((res, rej) => {
    const proc = spawn("node", [resolve(root, "scripts", "build.ts")], {
      stdio: "inherit",
      cwd: root,
    });
    proc.on("error", rej);
    proc.on("close", (code) =>
      code === 0 ? res() : rej(new Error(`build exited with ${code}`)),
    );
  });
}
