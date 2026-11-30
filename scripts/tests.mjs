// Runs the test suite in the runtime each file needs: `node scripts/tests.mjs node` or `node scripts/tests.mjs host`.
//
// omp 19.4+ loads extensions on Bun, and its UI library @oh-my-pi/pi-tui imports Bun's built-in modules (`bun`,
// `bun:ffi`, …) while it loads. A test file that reaches it, directly or through src/extension.ts, src/ui.ts,
// src/login.ts, src/key-prompt.ts, or src/omp-compat.ts, cannot load under Node, so it runs under `bun test`.
// Every other file runs under Node, as upstream does. Add a file to HOST_TESTS when it starts to reach those modules.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";

const HOST_TESTS = new Set([
  "extension.test.ts",
  "key-prompt.test.ts",
  "login.test.ts",
  "omp-compat.test.ts",
  "warden-s1.test.ts",
]);

const runtime = process.argv[2];
if (runtime !== "node" && runtime !== "host") {
  console.error("usage: node scripts/tests.mjs node|host");
  process.exit(2);
}
const files = readdirSync("tests").filter(name => name.endsWith(".test.ts"));
const missing = [...HOST_TESTS].filter(name => !files.includes(name));
if (missing.length) {
  console.error(`scripts/tests.mjs: HOST_TESTS names files that no longer exist: ${missing.join(", ")}`);
  process.exit(1);
}
const selected = files.filter(name => HOST_TESTS.has(name) === (runtime === "host")).map(name => `./tests/${name}`);
const result = runtime === "host"
  ? spawnSync("bun", ["test", ...selected], { stdio: "inherit" })
  : spawnSync(process.execPath, ["--import", "tsx", "--test", ...selected], { stdio: "inherit" });
process.exit(result.status ?? 1);
