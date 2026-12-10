/**
 * Reads templates/compat.json — the manifest recording when the templates
 * were last verified end-to-end and the exact dependency pins they were
 * verified against.
 *
 * The staleness warning produced here is a MITIGATION, NOT A FIX: it tells
 * you nobody has proven the templates still work; it cannot make them work.
 * The actual fix is the CI template-verify job, which generates a project,
 * installs it, builds it and runs doctor on it.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { CompatManifest } from "./types.js";

/** Package root: this module lives at <root>/dist/compat.js. */
function packageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
}

export function compatPath(): string {
  return path.join(packageRoot(), "templates", "compat.json");
}

export function loadCompat(): CompatManifest {
  const raw = fs.readFileSync(compatPath(), "utf8");
  const parsed = JSON.parse(raw) as CompatManifest;
  if (!parsed.lastVerified || !parsed.templateVersion || !Array.isArray(parsed.frameworks)) {
    throw new Error(`malformed compat manifest: ${compatPath()}`);
  }
  return parsed;
}

export interface Staleness {
  daysSinceVerified: number;
  stale: boolean;
  /** Human-readable loud warning, or null when fresh. */
  warning: string | null;
}

export function computeStaleness(compat: CompatManifest, now: Date = new Date()): Staleness {
  const verified = new Date(`${compat.lastVerified}T00:00:00Z`);
  if (Number.isNaN(verified.getTime())) {
    return {
      daysSinceVerified: -1,
      stale: true,
      warning: `compat.json has an unparseable lastVerified date ("${compat.lastVerified}") — treat every template as UNVERIFIED.`,
    };
  }
  const days = Math.floor((now.getTime() - verified.getTime()) / 86_400_000);
  const stale = days > compat.warnAfterDays;
  const warning = stale
    ? `TEMPLATE STALENESS WARNING: templates were last verified ${days} days ago ` +
      `(${compat.lastVerified}), beyond the ${compat.warnAfterDays}-day threshold. ` +
      `Generated code may no longer compile or may pin dependencies that moved. ` +
      `This warning is a mitigation, not a fix: verify by running ` +
      `'securekit doctor' on a freshly generated project, or check whether the ` +
      `upstream CI template-verify job is green.`
    : null;
  return { daysSinceVerified: days, stale, warning };
}

/** Express pins (exact versions) for generated package.json, from compat. */
export function pinsFor(compat: CompatManifest, framework: string): { deps: Record<string, string>; devDeps: Record<string, string> } | null {
  const fw = compat.frameworks.find((f) => f.id === framework && f.status === "implemented");
  if (!fw || !fw.deps) return null;
  return { deps: fw.deps, devDeps: fw.devDeps ?? {} };
}
