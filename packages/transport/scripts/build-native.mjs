import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(here, "..");
const repoRoot = resolve(pkgRoot, "..", "..");
const release = process.argv.includes("--release");
const profile = release ? "release" : "debug";

const cargoArgs = ["build", "--locked", "-p", "untethered-transport-napi"];
if (release) cargoArgs.push("--release");
execFileSync("cargo", cargoArgs, { cwd: repoRoot, stdio: "inherit" });

const ext = process.platform === "darwin" ? "dylib" : process.platform === "win32" ? "dll" : "so";
const prefix = process.platform === "win32" ? "" : "lib";
const source = join(repoRoot, "target", profile, `${prefix}untethered_transport_napi.${ext}`);
if (!existsSync(source)) {
  throw new Error(`Expected native addon at ${source}`);
}
const destDir = join(pkgRoot, "native");
mkdirSync(destDir, { recursive: true });
copyFileSync(source, join(destDir, "untethered_transport.node"));
