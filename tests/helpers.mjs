/**
 * Shared helpers for the securekit test-suite. Not a test file itself
 * (run-tests.mjs only passes *.test.js to node --test). Fully offline:
 * the CLI is spawned from dist/, fixtures live in the repo, generated
 * projects land in os.tmpdir() and are removed in after() hooks.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const CLI = path.join(ROOT, "dist", "cli.js");

export function cli(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    ...opts,
  });
}

const tmpDirs = [];

export function mkTmp(prefix = "securekit-test-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

export function cleanupTmps() {
  for (const dir of tmpDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  }
}

/** Create a project via the real CLI; throws with output if it fails. */
export function createProject(name, extraArgs = []) {
  const dir = mkTmp("securekit-gen-");
  const target = path.join(dir, name);
  const res = cli(["create", name, "--dir", target, ...extraArgs]);
  if (res.status !== 0) {
    throw new Error(`create failed (${res.status}):\n${res.stdout}\n${res.stderr}`);
  }
  return { root: dir, target };
}

/**
 * A copy of examples/bad-project with an .env file added.
 *
 * sk-env-committed must fire when an env file sits in the tree, but the
 * repository cannot carry that fixture: .gitignore excludes .env precisely so it
 * can never be committed, so the file existed only in a developer's dirty
 * working tree — the coverage test passed locally and failed in every clean
 * checkout. Assembling it here makes rule reachability provable anywhere, and
 * the values are non-format-exact placeholders.
 */
export function badProjectWithEnv() {
  const dir = mkTmp("securekit-bad-");
  fs.cpSync(path.join(ROOT, "examples", "bad-project"), dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, ".env"),
    "API_KEY=placeholder-not-a-real-value\nSESSION_SECRET=placeholder-not-a-real-value\n",
    "utf8"
  );
  return dir;
}

export function readIfExists(p) {
  try {
    return fs.readFileSync(p, "utf8");
  } catch {
    return null;
  }
}

/** All files under dir (relative paths, forward slashes). */
export function listFiles(dir, relBase = "") {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = relBase ? relBase + "/" + e.name : e.name;
    if (e.isDirectory()) out.push(...listFiles(path.join(dir, e.name), rel));
    else out.push(rel);
  }
  return out;
}
