/**
 * SARIF 2.1.0 output validity. Checked against the structural contract GitHub
 * Code Scanning consumes — a file that parses but lacks driver.rules or
 * startLine is rejected by the uploader, so these are hard assertions.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { AUDIT_RULES } from "../dist/rules.js";
import { cli, cleanupTmps, mkTmp } from "./helpers.mjs";

after(cleanupTmps);

function auditSarif() {
  const out = path.join(mkTmp(), "findings.sarif");
  const r = cli(["audit", path.join("examples", "bad-project"), "--format", "sarif", "--output", out]);
  assert.equal(r.status, 1, "bad fixture must still report findings via sarif");
  assert.ok(fs.existsSync(out), "--output must write the SARIF file");
  return JSON.parse(fs.readFileSync(out, "utf8"));
}

test("SARIF document has the 2.1.0 envelope", () => {
  const doc = auditSarif();
  assert.equal(doc.version, "2.1.0");
  assert.ok(typeof doc.$schema === "string" && doc.$schema.includes("sarif-2.1.0"));
  assert.ok(Array.isArray(doc.runs) && doc.runs.length === 1);
});

test("driver carries tool identity and one rule entry per fired rule id", () => {
  const doc = auditSarif();
  const driver = doc.runs[0].tool.driver;
  assert.equal(driver.name, "securekit");
  assert.match(driver.version, /^\d+\.\d+\.\d+$/);
  assert.ok(Array.isArray(driver.rules) && driver.rules.length > 0);
  const ids = driver.rules.map((r) => r.id);
  assert.deepEqual([...new Set(ids)].sort(), ids.sort(), "rule ids unique");
  for (const rule of driver.rules) {
    assert.ok(AUDIT_RULES.some((r) => r.id === rule.id), `${rule.id} exists in registry`);
    assert.ok(rule.shortDescription?.text?.length > 0);
    assert.ok(rule.fullDescription?.text?.length > 0);
    assert.ok(/^https:\/\//.test(rule.helpUri));
    assert.ok(Number.parseFloat(rule.properties["security-severity"]) > 0);
  }
});

test("results carry ruleId, level and a relative region location", () => {
  const doc = auditSarif();
  const results = doc.runs[0].results;
  assert.ok(results.length > 0);
  const driverIds = new Set(doc.runs[0].tool.driver.rules.map((r) => r.id));
  for (const res of results) {
    assert.ok(driverIds.has(res.ruleId), `${res.ruleId} declared in driver.rules`);
    assert.ok(["error", "warning", "note"].includes(res.level));
    assert.ok(res.message?.text?.length > 0);
    const loc = res.locations[0].physicalLocation;
    const uri = loc.artifactLocation.uri;
    assert.notEqual(uri.startsWith("/"), true, "uri must be relative");
    assert.notEqual(/^[A-Za-z]:/.test(uri), true, "uri must not be absolute (no drive letters)");
    assert.ok(!uri.includes(".."), "uri must not traverse");
    assert.ok(!uri.includes("\\"), "uri uses forward slashes");
    assert.equal(typeof loc.region.startLine, "number");
    assert.ok(loc.region.startLine >= 1);
    // SARIF spec puts uriBaseId on artifactLocation, not physicalLocation.
    assert.equal(loc.artifactLocation.uriBaseId, "SRCROOT");
  }
  assert.ok(doc.runs[0].originalUriBaseIds.SRCROOT.uri.startsWith("file:///"));
});

test("SARIF with zero findings stays structurally valid", () => {
  const out = path.join(mkTmp(), "empty.sarif");
  const r = cli(["audit", path.join("examples", "empty-dir"), "--format", "sarif", "--output", out]);
  assert.equal(r.status, 0);
  const doc = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.equal(doc.version, "2.1.0");
  assert.deepEqual(doc.runs[0].results, []);
  assert.ok(Array.isArray(doc.runs[0].tool.driver.rules));
});
