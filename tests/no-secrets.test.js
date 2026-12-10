/**
 * No provider-token-shaped literal may ever appear in a tracked file — this
 * is a scaffolder, precisely the place people paste real values, and GitHub
 * Push Protection rejects such pushes outright.
 *
 * The patterns below are assembled from fragments at runtime (mirroring
 * secretguard/scripts/fixture-values.mjs) so this test file cannot match its
 * own patterns.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createProject, cleanupTmps, readIfExists } from "./helpers.mjs";

after(cleanupTmps);

const j = (...parts) => parts.join("");
const TOKEN_PATTERNS = [
  ["github-classic-token", new RegExp(j("ghp", "_", "[A-Za-z0-9]{36}"))],
  ["github-fine-grained-token", new RegExp(j("github_pat", "_[A-Za-z0-9_]{30,}"))],
  ["aws-access-key-id", new RegExp(j("AKIA", "[0-9A-Z]{16}"))],
  ["stripe-secret", new RegExp(j("sk", "_", "(live|test)_", "[A-Za-z0-9]{24,}"))],
  ["npm-token", new RegExp(j("npm", "_", "[A-Za-z0-9]{36}"))],
  ["slack-token", new RegExp(j("xox[baprs]", "-", "[0-9A-Za-z-]{10,}"))],
  ["sendgrid-key", new RegExp(j("SG", "\\.", "[A-Za-z0-9_]{16,}", "\\.", "[A-Za-z0-9_]{16,}"))],
  ["google-api-key", new RegExp(j("AIza", "[0-9A-Za-z_-]{35}"))],
  ["pem-private-key", new RegExp(j("-----BEGIN", "[A-Z ]*PRIVATE KEY-----"))],
];

const SKIP_DIRS = new Set(["node_modules", "dist", ".git", "docs", "coverage"]);

function repoTextFiles(rootDir) {
  const out = [];
  const walk = (abs, rel) => {
    for (const e of fs.readdirSync(abs, { withFileTypes: true })) {
      const relPath = rel ? rel + "/" + e.name : e.name;
      const child = path.join(abs, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(child, relPath);
      } else if (e.isFile()) {
        const text = fs.readFileSync(child, "utf8");
        if (text.includes("\0")) continue;
        out.push([relPath, text]);
      }
    }
  };
  walk(rootDir, "");
  return out;
}

function assertClean(label, files) {
  for (const [rel, text] of files) {
    for (const [name, re] of TOKEN_PATTERNS) {
      assert.equal(re.test(text), false, `${label}: ${rel} matches ${name} — replace the literal with REPLACE_ME_NOT_A_REAL_TOKEN`);
    }
  }
}

test("no tracked repository file contains a credential-shaped literal", () => {
  const files = repoTextFiles(process.cwd());
  assert.ok(files.length > 25, "sanity: expected to scan the whole repo");
  assertClean("repo", files);
});

test("generated projects (all auth modes) contain no credential-shaped literals", () => {
  for (const mode of ["session", "jwt", "none"]) {
    const { target } = createProject("nosecrets-" + mode, ["--auth", mode]);
    const files = repoTextFiles(target);
    assert.ok(files.length > 15, `generated ${mode} project must have files to scan`);
    assertClean(`generated:${mode}`, files);
    if (mode !== "none") {
      const example = readIfExists(path.join(target, ".env.example")) ?? "";
      assert.match(example, /REPLACE_ME/, "secret slots use placeholders, never format-exact values");
    }
  }
});
