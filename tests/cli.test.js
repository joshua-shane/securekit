/**
 * The CLI contract: help/version, exit codes. Every failure path — malformed
 * args AND a failed generation — must exit 2, never 0. CI greps these codes.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { cli, cleanupTmps, mkTmp } from "./helpers.mjs";

after(cleanupTmps);

test("--help exits 0 and prints usage", () => {
  for (const flag of ["--help", "-h", "help"]) {
    const r = cli([flag]);
    assert.equal(r.status, 0, `${flag} exit`);
    assert.match(r.stdout, /Usage:/);
    assert.match(r.stdout, /securekit create <name>/);
  }
});

test("no arguments prints usage and exits 0", () => {
  const r = cli([]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage:/);
});

test("--version prints the package version and exits 0", () => {
  const r = cli(["--version"]);
  assert.equal(r.status, 0);
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  assert.equal(r.stdout.trim(), pkg.version);
});

test("unknown command exits 2 with an error on stderr", () => {
  const r = cli(["frobnicate"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown command/);
});

test("create with a missing name exits 2", () => {
  const r = cli(["create"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /exactly one project name/);
});

test("create with two names exits 2", () => {
  const r = cli(["create", "a", "b"]);
  assert.equal(r.status, 2);
});

test("invalid option VALUES exit 2, not a silent default", () => {
  const cases = [
    [["create", "x", "--auth", "basic"], /unsupported --auth/],
    [["create", "x", "--pm", "brew"], /unsupported --pm/],
    [["create", "x", "--license", "gpl"], /unsupported --license/],
    [["create", "x", "--framework", "fastify"], /unsupported --framework/],
    [["create", "x", "--include", "nope"], /unknown --include/],
    [["audit", ".", "--format", "xml"], /unknown --format/],
  ];
  for (const [args, re] of cases) {
    const r = cli(args);
    assert.equal(r.status, 2, `${args.join(" ")} -> ${r.stderr}`);
    assert.match(r.stderr, re);
  }
});

test("unknown flags and duplicate flags exit 2", () => {
  const unknown = cli(["create", "x", "--turbo"]);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown option/);
  const dup = cli(["create", "x", "--auth", "jwt", "--auth", "none"]);
  assert.equal(dup.status, 2);
  assert.match(dup.stderr, /more than once/);
  const dangling = cli(["create", "x", "--auth"]);
  assert.equal(dangling.status, 2);
  assert.match(dangling.stderr, /requires a value/);
});

test("unsafe project names are refused with exit 2", () => {
  for (const bad of ["../traversal", "Sub Dir", "A".repeat(80), "UPPER"]) {
    const r = cli(["create", bad, "--dir", path.join(mkTmp(), "x")]);
    assert.equal(r.status, 2, `name "${bad}" must be refused`);
    assert.match(r.stderr, /invalid project name/);
  }
});

test("create refuses to overwrite a non-empty directory (exit 2)", () => {
  const dir = mkTmp();
  fs.writeFileSync(path.join(dir, "keep-me.txt"), "precious");
  const r = cli(["create", "svc", "--dir", dir]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /not empty/);
  assert.equal(fs.readFileSync(path.join(dir, "keep-me.txt"), "utf8"), "precious");
});

test("a FAILED generation exits 2 rather than 0", () => {
  // Valid name/options, but the target path is an existing regular file:
  // writing must fail loudly, with the contract's usage-error code.
  const dir = mkTmp();
  const filePath = path.join(dir, "blocked");
  fs.writeFileSync(filePath, "not a directory");
  const r = cli(["create", "svc", "--dir", filePath]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /error/);
});

test("audit on a missing directory exits 2; bad-project exits 1", () => {
  const missing = cli(["audit", path.join(mkTmp(), "does-not-exist")]);
  assert.equal(missing.status, 2);
  const bad = cli(["audit", path.join("examples", "bad-project")]);
  assert.equal(bad.status, 1, "findings must be a non-zero exit for CI");
});
