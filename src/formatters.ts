/**
 * Output formatters shared by audit and doctor: human table, stable JSON,
 * SARIF 2.1.0 (same run/result shape as the sibling scanners so viewers
 * like Code Scanning render it).
 */
import type { AuditResult, Finding } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { AUDIT_RULES } from "./rules.js";
import { version } from "./version.js";

export interface FormatOptions {
  color: boolean;
  quiet: boolean;
}

const ANSI = { reset: "\u001b[0m", dim: "\u001b[2m", red: "\u001b[31m", yellow: "\u001b[33m", gray: "\u001b[90m", bold: "\u001b[1m" };

function sevColor(s: Finding["severity"], color: boolean): string {
  if (!color) return s.padEnd(8);
  const c = s === "critical" || s === "high" ? ANSI.red : s === "medium" ? ANSI.yellow : ANSI.gray;
  return `${c}${s.padEnd(8)}${ANSI.reset}`;
}

export function formatTable(findings: Finding[], opts: FormatOptions, filesScanned: number): string {
  if (findings.length === 0) {
    return opts.quiet ? "" : `No findings. (${filesScanned} files scanned)`;
  }
  const rows: string[] = [];
  const dim = (s: string) => (opts.color ? `${ANSI.dim}${s}${ANSI.reset}` : s);
  const gray = (s: string) => (opts.color ? `${ANSI.gray}${s}${ANSI.reset}` : s);
  rows.push(`${"SEVERITY".padEnd(8)}  ${"RULE".padEnd(32)}  LOCATION`);
  rows.push("─".repeat(72));
  for (const f of findings) {
    rows.push(`${sevColor(f.severity, opts.color)}  ${f.id.padEnd(32)}  ${f.file}:${f.line}`);
    if (!opts.quiet) {
      rows.push(`${" ".repeat(44)}${dim(f.title)}`);
      if (f.snippet) rows.push(`${" ".repeat(44)}${gray(f.snippet)}`);
    }
  }
  if (!opts.quiet) {
    const counts = new Map<string, number>();
    for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
    const summary = [...counts.entries()]
      .sort((a, b) => SEVERITY_ORDER[b[0] as Finding["severity"]] - SEVERITY_ORDER[a[0] as Finding["severity"]])
      .map(([s, n]) => `${n} ${s}`)
      .join(", ");
    rows.push("─".repeat(72));
    rows.push(`${findings.length} findings (${summary}) across ${filesScanned} files`);
  }
  return rows.join("\n");
}

export function formatJson(result: AuditResult): string {
  return JSON.stringify({ tool: "securekit", version, ...result }, null, 2);
}

const SARIF_LEVEL: Record<Finding["severity"], "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

export function toSarif(findings: Finding[], artifactUriBase: string): object {
  const usedRuleIds = [...new Set(findings.map((f) => f.id))];
  const rules = usedRuleIds.map((id) => {
    const meta = AUDIT_RULES.find((r) => r.id === id);
    return {
      id,
      name: meta?.title ?? id,
      shortDescription: { text: meta?.title ?? id },
      fullDescription: { text: meta?.description ?? id },
      helpUri: meta?.referenceUrl ?? "https://github.com/joshua-shane/securekit",
      properties: { "security-severity": severityScore(meta?.severity ?? "low") },
    };
  });
  const results = findings.map((f) => ({
    ruleId: f.id,
    level: SARIF_LEVEL[f.severity],
    message: { text: `${f.title} — ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file, uriBaseId: "SRCROOT" },
          region: { startLine: f.line },
        },
      },
    ],
    ...(f.cwe ? { partialFingerprints: { cwe: f.cwe } } : {}),
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "securekit", version, informationUri: "https://github.com/joshua-shane/securekit", rules } },
        originalUriBaseIds: { SRCROOT: { uri: artifactUriBase } },
        results,
      },
    ],
  };
}

function severityScore(s: string): string {
  switch (s) {
    case "critical": return "9.5";
    case "high": return "8.0";
    case "medium": return "6.0";
    case "low": return "3.5";
    default: return "1.0";
  }
}
