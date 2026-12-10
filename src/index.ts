/**
 * Library entry point (package.json "main"). The CLI is one consumer of this
 * API; programmatic use (CI glue, embedders) should not re-parse argv.
 */
export type {
  AuditResult,
  DoctorResult,
  Finding,
  RuleMeta,
  Severity,
  Confidence,
  CompatManifest,
  GenerationMarker,
  CreateOptions,
} from "./types.js";
export { AUDIT_RULES, RULE_IDS, ruleMeta } from "./rules.js";
export { auditProject } from "./audit/engine.js";
export { formatJson, formatTable, toSarif } from "./formatters.js";
export { loadCompat, computeStaleness, pinsFor, compatPath } from "./compat.js";
export { createProject, normalizeOptions, buildFileMap, CreateError, DEFAULT_INCLUDE, ALLOWED_INCLUDES } from "./create.js";
export { runDoctor, readMarker } from "./doctor.js";
export { walkProject } from "./walk.js";
export { version } from "./version.js";
export { main as cliMain } from "./cli.js";
