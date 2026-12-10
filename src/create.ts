/**
 * The `create` orchestration: turns template functions into a file map and
 * writes it atomically-enough into a fresh directory. Every emitted byte goes
 * through a template module under src/templates/, so the test-suite can
 * assert on the exact generated text without running the CLI.
 */
import fs from "node:fs";
import path from "node:path";
import { loadCompat, pinsFor } from "./compat.js";
import { version } from "./version.js";
import type { CompatManifest, CreateOptions, GenerationMarker } from "./types.js";
import {
  type TemplateCtx,
  ciWorkflow,
  dockerfile,
  envExample,
  eslintConfig,
  mitLicense,
  projectGitignore,
  projectPackageJson,
  projectReadme,
  projectTsconfig,
  selfcheckScript,
} from "./templates/project.js";
import {
  configTs,
  corsMiddlewareTs,
  errorsTs,
  jwtTs,
  logTs,
  passwordsTs,
  rateLimitTs,
  sessionTs,
} from "./templates/source.js";
import { appTs, indexTs, routesTs, securityTestTs } from "./templates/entry.js";

export const DEFAULT_INCLUDE = ["ci", "deps", "secrets"];
export const ALLOWED_INCLUDES = new Set(["ci", "deps", "secrets", "lint", "docker", "sarif"]);
const AUTH_MODES = new Set(["session", "jwt", "none"]);
const PM_IDS = new Set(["npm", "pnpm", "yarn"]);
const LICENSE_IDS = new Set(["mit", "none"]);
const NAME_RE = /^[a-z0-9._-]{1,72}$/;

/** User-facing failure: the CLI maps every CreateError to exit code 2. */
export class CreateError extends Error {}

export function defaultCreateOptions(): CreateOptions {
  return { framework: "express", auth: "session", db: "none", include: [...DEFAULT_INCLUDE], license: "mit", pm: "npm" };
}

/** Validate raw option values; returns a normalized CreateOptions. */
export function normalizeOptions(raw: {
  framework?: string;
  auth?: string;
  include?: string[];
  license?: string;
  pm?: string;
}): CreateOptions {
  const base = defaultCreateOptions();
  if (raw.framework !== undefined && raw.framework !== "express") {
    throw new CreateError(`unsupported --framework "${raw.framework}" (only express is implemented; fastify/hono are Roadmap)`);
  }
  if (raw.auth !== undefined) {
    if (!AUTH_MODES.has(raw.auth)) throw new CreateError(`unsupported --auth "${raw.auth}" (expected session | jwt | none)`);
    base.auth = raw.auth as CreateOptions["auth"];
  }
  if (raw.pm !== undefined) {
    if (!PM_IDS.has(raw.pm)) throw new CreateError(`unsupported --pm "${raw.pm}" (expected npm | pnpm | yarn)`);
    base.pm = raw.pm as CreateOptions["pm"];
  }
  if (raw.license !== undefined) {
    if (!LICENSE_IDS.has(raw.license)) throw new CreateError(`unsupported --license "${raw.license}" (expected mit | none)`);
    base.license = raw.license as CreateOptions["license"];
  }
  if (raw.include !== undefined) {
    const include = raw.include.map((s) => s.trim()).filter(Boolean);
    for (const flag of include) {
      if (!ALLOWED_INCLUDES.has(flag)) {
        throw new CreateError(`unknown --include flag "${flag}" (allowed: ${[...ALLOWED_INCLUDES].join(", ")})`);
      }
    }
    base.include = [...new Set(include)];
  }
  return base;
}

export function buildFileMap(name: string, opts: CreateOptions, compat: CompatManifest): Map<string, string> {
  const pins = pinsFor(compat, opts.framework);
  if (!pins) throw new CreateError(`compat manifest has no implemented pins for framework "${opts.framework}"`);
  const ctx: TemplateCtx = { name, opts, compat, deps: pins.deps, devDeps: pins.devDeps };

  const files = new Map<string, string>();
  files.set("package.json", projectPackageJson(ctx));
  files.set("tsconfig.json", projectTsconfig());
  files.set(".gitignore", projectGitignore());
  files.set(".env.example", envExample(ctx));
  files.set("README.md", projectReadme(ctx));
  files.set("src/config.ts", configTs(ctx));
  files.set("src/app.ts", appTs());
  files.set("src/index.ts", indexTs());
  files.set("src/routes.ts", routesTs(ctx));
  files.set("src/log.ts", logTs());
  files.set("src/errors.ts", errorsTs());
  files.set("src/middleware/cors.ts", corsMiddlewareTs());
  files.set("src/middleware/rateLimit.ts", rateLimitTs());
  files.set("test/security.test.ts", securityTestTs(ctx));
  if (opts.auth === "session" || opts.auth === "jwt") files.set("src/auth/passwords.ts", passwordsTs());
  if (opts.auth === "session") files.set("src/auth/session.ts", sessionTs());
  if (opts.auth === "jwt") files.set("src/auth/jwt.ts", jwtTs(ctx));
  if (opts.include.includes("ci")) files.set(".github/workflows/ci.yml", ciWorkflow(ctx));
  if (opts.include.includes("docker")) files.set("Dockerfile", dockerfile());
  if (opts.include.includes("lint")) files.set("eslint.config.js", eslintConfig());
  if (opts.include.includes("sarif")) files.set("scripts/security-selfcheck.mjs", selfcheckScript());
  if (opts.license === "mit") files.set("LICENSE", mitLicense());
  return files;
}

export interface CreateOutcome {
  dir: string;
  files: string[];
  marker: GenerationMarker;
  warnings: string[];
}

/**
 * Generate a project. Fails (CreateError -> exit 2) rather than half-writing:
 * target validation happens before any file is created.
 */
export function createProject(name: string, targetDir: string, opts: CreateOptions, force: boolean): CreateOutcome {
  if (!NAME_RE.test(name)) {
    throw new CreateError(`invalid project name "${name}": use 1-72 chars of [a-z0-9._-] (no path separators)`);
  }
  if (name === "." || name === "..") throw new CreateError(`invalid project name "${name}"`);
  const dir = path.resolve(targetDir);

  // Refuse to overwrite a non-empty directory unless --force.
  let entries: string[] = [];
  try {
    entries = fs.readdirSync(dir);
  } catch {
    entries = [];
  }
  if (entries.length > 0 && !force) {
    throw new CreateError(`target directory ${dir} is not empty (pass --force to write into it anyway)`);
  }

  const compat = loadCompat();
  const files = buildFileMap(name, opts, compat);

  try {
    fs.mkdirSync(dir, { recursive: true });
    for (const [rel, content] of files) {
      const abs = path.join(dir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, "utf8");
    }
  } catch (err) {
    throw new CreateError(`generation failed while writing ${dir}: ${err instanceof Error ? err.message : String(err)}`);
  }

  const marker: GenerationMarker = {
    tool: "securekit",
    toolVersion: version,
    templateVersion: compat.templateVersion,
    generatedAt: new Date().toISOString(),
    options: opts,
  };
  try {
    fs.writeFileSync(path.join(dir, ".securekit.json"), JSON.stringify(marker, null, 2) + "\n", "utf8");
  } catch (err) {
    throw new CreateError(`generation failed while writing marker: ${err instanceof Error ? err.message : String(err)}`);
  }

  return { dir, files: [...files.keys(), ".securekit.json"], marker, warnings: [] };
}
