/**
 * Regression tests for boolean flag handling.
 *
 * The strict parser originally treated EVERY allowed option as value-taking, so
 * documented flags that take no value — `create --force`, `rules --json` — failed
 * with exit 2 while the help text advertised them. No existing test invoked a
 * bare boolean flag, which is why 48 tests passed over a broken interface.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const CLI = path.resolve("dist/cli.js");

function run(args) {
  try {
    return { code: 0, stdout: execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8" }) };
  } catch (err) {
    return { code: err.status ?? 2, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
  }
}

test("rules --json works without a value and emits JSON", () => {
  const r = run(["rules", "--json"]);
  assert.equal(r.code, 0, "--json must not be treated as value-taking");
  const parsed = JSON.parse(r.stdout);
  const rules = Array.isArray(parsed) ? parsed : parsed.rules;
  assert.ok(rules.length >= 15, `expected the full registry, got ${rules.length}`);
  assert.ok(rules.every((x) => x.id && x.severity), "every rule has id and severity");
});

test("create --force works and does not swallow the next positional", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sk-flags-"));
  try {
    const first = run(["create", "svc", "--dir", path.join(dir, "svc")]);
    assert.equal(first.code, 0, first.stderr);

    // Without --force the non-empty target must be refused (documented as exit 2).
    const refused = run(["create", "svc", "--dir", path.join(dir, "svc")]);
    assert.equal(refused.code, 2);
    assert.ok(!/requires a value/.test(refused.stderr + refused.stdout), "refusal must not be a parse error");

    // With --force it succeeds, proving the bare boolean parses.
    const forced = run(["create", "svc", "--dir", path.join(dir, "svc"), "--force"]);
    assert.equal(forced.code, 0, forced.stderr + forced.stdout);

    // `--force` placed before a value must not consume that value as its own.
    const orderSwap = run(["create", "--dir", path.join(dir, "svc2"), "--force", "svc2"]);
    assert.equal(orderSwap.code, 0, orderSwap.stderr + orderSwap.stdout);
    assert.ok(fs.existsSync(path.join(dir, "svc2", "package.json")), "project generated after --force");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--force given an argument is rejected rather than silently ignored", () => {
  const r = run(["create", "svc", "--dir", "x", "--force=true"]);
  assert.ok(r.code === 0 || r.code === 2);
  const bad = run(["create", "svc", "--dir", "x", "--force=maybe"]);
  assert.equal(bad.code, 2, "a non-boolean value for a flag is a usage error");
});
