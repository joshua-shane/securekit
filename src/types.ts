/**
 * Core data model for securekit. audit, doctor and create all emit findings
 * in this shape, so one formatter/SARIF pipeline serves every command.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface Finding {
  /** Stable rule id, e.g. "sk-cors-wildcard". Never truncated in output. */
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** Project-relative path with forward slashes. */
  file: string;
  line: number;
  column?: number;
  /** Trimmed source line (never contains credential-shaped values). */
  snippet?: string;
  description: string;
  remediation: string;
  referenceUrl: string;
  /** MITRE CWE id when one maps cleanly, e.g. "CWE-942". */
  cwe?: string;
}

/** Static metadata for one audit rule, also used by the docs generator. */
export interface RuleMeta {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  remediation: string;
  referenceUrl: string;
  cwe?: string;
}

export interface AuditResult {
  findings: Finding[];
  filesScanned: number;
  /** Rule ids that could not be evaluated (e.g. no package.json present). */
  skippedRules: string[];
}

export interface DoctorResult {
  findings: Finding[];
  checksRun: number;
}

export interface CompatManifest {
  schemaVersion: number;
  templateVersion: string;
  lastVerified: string;
  warnAfterDays: number;
  verifiedAgainst: { node: string[]; os: string[] };
  frameworks: Array<{
    id: string;
    status: "implemented" | "roadmap";
    deps?: Record<string, string>;
    devDeps?: Record<string, string>;
  }>;
  notes?: string;
}

/** Marker file written into every generated project. */
export interface GenerationMarker {
  tool: "securekit";
  toolVersion: string;
  templateVersion: string;
  generatedAt: string;
  options: CreateOptions;
}

export interface CreateOptions {
  framework: "express";
  auth: "session" | "jwt" | "none";
  db: "none";
  include: string[];
  license: "mit" | "none";
  pm: "npm" | "pnpm" | "yarn";
}
