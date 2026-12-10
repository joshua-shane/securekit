/**
 * Audit engine: evaluate an EXISTING project against the rule set that the
 * securekit template claims to satisfy (src/rules.ts).
 *
 * Detection is line-scanning with tight anchors, not an AST. That trades
 * some precision for zero dependencies; every rule therefore carries a
 * confidence value, and findings quote the exact line so humans can confirm
 * quickly.
 */
import path from "node:path";
import { ruleMeta } from "../rules.js";
import type { AuditResult, Finding, RuleMeta } from "../types.js";
import { walkProject, lineMatches, snippetOf, type ScannedFile } from "../walk.js";

interface Ctx {
  files: ScannedFile[];
  byRel: Map<string, ScannedFile>;
  skipped: string[];
}

function isSource(rel: string): boolean {
  return /\.(ts|js|mjs|cjs)$/.test(rel) && !rel.endsWith(".d.ts");
}

function sourceFiles(ctx: Ctx): ScannedFile[] {
  return ctx.files.filter((f) => isSource(f.rel));
}

/** Build a finding from registry metadata; line numbers are 1-based. */
function emit(meta: RuleMeta, file: string, line: number, snippet?: string): Finding {
  return {
    id: meta.id,
    title: meta.title,
    severity: meta.severity,
    confidence: meta.confidence,
    file,
    line,
    snippet,
    description: meta.description,
    remediation: meta.remediation,
    referenceUrl: meta.referenceUrl,
    ...(meta.cwe ? { cwe: meta.cwe } : {}),
  };
}

const SERVER_RE = /["']express["']|["']fastify["']|node:http|require\(['"]http['"]\)/;
const RATE_LIMIT_RE = /rateLimit|rate-limit|rate limiter|RateLimiter|throttle|limiter/i;
const HEADERS_RE = /helmet\s*\(|["']Strict-Transport-Security["']|["']X-Content-Type-Options["']/;
const CORS_USE_RE = /\bcors\s*\(|["']Access-Control-Allow-Origin["']/;
const CORS_WILDCARD_RE = /origin\s*:\s*(["']\*["']|\*\s*[},])|\bcors\s*\(\s*\)|["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']/;
const CORS_CREDS_RE = /credentials\s*:\s*true|["']Access-Control-Allow-Credentials["']\s*,\s*["']?true/i;
const BODY_PARSER_EMPTY_RE = /\.(json|urlencoded)\(\s*\)/;
const WEAK_HASH_RE = /createHash\(\s*["'](md5|sha1)["']\)|\bmd5\b|\bsha1\b/i;
const SECRET_CONTEXT_RE = /passw(or)?d|passwd|secret|token|api[-_]?key|otp/i;
const DEBUG_TRUE_RE = /\bdebug\s*:\s*true\b|["']trust debug["']/;
// Flag/csrf analysis anchors on ACTUAL set sites only: `res.cookie(`. Header
// READS like headers.get("set-cookie") (common in tests) are not cookie sets.
const COOKIE_WRITE_RE = /res\.cookie\s*\(/i;
const COMMENT_LINE_RE = /^\s*(\/\/|\*|\/\*)/;
const CSRF_RE = /csrf|_token|double.?submit|synchronizer/i;
const STATE_ROUTE_RE = /\b(?:app|router)\.(post|put|patch|delete)\s*\(/;
const TRUST_PROXY_TRUE_RE = /["']trust proxy["']\s*,\s*true|trustProxy\s*:\s*true/;
const JWT_LIB_RE = /["']jsonwebtoken["']|\bjwt\.verify\s*\(/;
const JWT_ALGS_RE = /algorithms\s*:\s*\[/;
const JWT_HEADER_ALG_RE = /(?:decoded|token)\.header\.alg/i;

const RANGE_DEP_RE = /^[\^~>*=]|\.x$/;

// ---------------------------------------------------------------- rules ---

function checkServerPresent(ctx: Ctx): ScannedFile | null {
  for (const f of sourceFiles(ctx)) {
    if (SERVER_RE.test(f.content)) return f;
  }
  return null;
}

function checkNoSecurityHeaders(ctx: Ctx): Finding[] {
  const entry = checkServerPresent(ctx);
  if (!entry) return [];
  const src = sourceFiles(ctx);
  if (src.some((f) => HEADERS_RE.test(f.content))) return [];
  const hit = lineMatches(entry, SERVER_RE)[0];
  return [emit(ruleMeta("sk-no-security-headers")!, entry.rel, hit?.line ?? 1, hit && snippetOf(hit.text))];
}

function checkCors(ctx: Ctx): Finding[] {
  const findings: Finding[] = [];
  const wildcard = ruleMeta("sk-cors-wildcard")!;
  const wildcardCreds = ruleMeta("sk-cors-wildcard-credentials")!;
  for (const f of sourceFiles(ctx)) {
    if (!CORS_USE_RE.test(f.content) && !/\bapp\.use\(\s*cors/.test(f.content)) continue;
    const hits = lineMatches(f, CORS_WILDCARD_RE);
    if (hits.length === 0) continue;
    const hasCreds = CORS_CREDS_RE.test(f.content);
    for (const h of hits) {
      findings.push(
        hasCreds
          ? emit(wildcardCreds, f.rel, h.line, snippetOf(h.text))
          : emit(wildcard, f.rel, h.line, snippetOf(h.text))
      );
    }
  }
  return findings;
}

function checkNoBodyLimit(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-no-body-limit")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    if (!/express|body-parser/.test(f.content)) continue;
    for (const h of lineMatches(f, BODY_PARSER_EMPTY_RE)) {
      findings.push(emit(meta, f.rel, h.line, snippetOf(h.text)));
    }
  }
  return findings;
}

function checkWeakHash(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-weak-password-hash")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    const lines = f.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      // Comment lines documenting why a hash is weak must not be reported as
      // using it (the template's own passwords.ts would false-positive).
      if (COMMENT_LINE_RE.test(lines[i])) continue;
      if (!WEAK_HASH_RE.test(lines[i])) continue;
      const window = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join("\n");
      if (SECRET_CONTEXT_RE.test(window)) {
        findings.push(emit(meta, f.rel, i + 1, snippetOf(lines[i])));
      }
    }
  }
  return findings;
}

function checkDebugInProd(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-debug-in-prod")!;
  const findings: Finding[] = [];
  for (const f of ctx.files) {
    if (!isSource(f.rel) && !/(^|\/)config\./.test(f.rel)) continue;
    for (const h of lineMatches(f, DEBUG_TRUE_RE)) {
      findings.push(emit(meta, f.rel, h.line, snippetOf(h.text)));
    }
  }
  return findings;
}

function checkStackLeak(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-stack-trace-leak")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    for (const h of lineMatches(f, /(res|reply|response)\s*\.\s*(send|json|status)/g)) {
      // Server-side logging of err.stack is correct behavior; only a write
      // toward the client response counts as a leak.
      if (/\.stack\b/.test(h.text) || /res(?:ponse)?\s*\.\s*json\(\s*err\b/.test(h.text) || /reply\s*\.\s*send\(\s*err\b/.test(h.text)) {
        findings.push(emit(meta, f.rel, h.line, snippetOf(h.text)));
      }
    }
  }
  return findings;
}

function checkEnvCommitted(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-env-committed")!;
  const findings: Finding[] = [];
  for (const f of ctx.files) {
    const base = path.posix.basename(f.rel);
    if (!base.startsWith(".env") || /\.env\.(example|template)$/.test(base)) continue;
    const hit = lineMatches(f, /^\s*[A-Za-z0-9_.]+\s*=\s*\S/)[0];
    if (hit) findings.push(emit(meta, f.rel, hit.line, "# values redacted"));
  }
  return findings;
}

function checkCsrfMissing(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-csrf-missing")!;
  const src = sourceFiles(ctx);
  const cookieFiles = src.filter((f) => COOKIE_WRITE_RE.test(f.content) || /express-session|sessionToken/.test(f.content));
  if (cookieFiles.length === 0) return [];
  const stateRoute = src.flatMap((f) => lineMatches(f, STATE_ROUTE_RE))[0];
  if (!stateRoute) return [];
  if (src.some((f) => CSRF_RE.test(f.content))) return [];
  const anchor = cookieFiles[0];
  const hit = lineMatches(anchor, COOKIE_WRITE_RE)[0];
  return [emit(meta, anchor.rel, hit?.line ?? stateRoute.line, hit && snippetOf(hit.text))];
}

function checkUnpinned(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-unpinned-deps")!;
  const pkg = ctx.byRel.get("package.json");
  if (!pkg) {
    ctx.skipped.push(meta.id);
    return [];
  }
  let parsed: { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
  try {
    parsed = JSON.parse(pkg.content);
  } catch {
    ctx.skipped.push(meta.id);
    return [];
  }
  const findings: Finding[] = [];
  for (const section of ["dependencies", "devDependencies"] as const) {
    for (const [dep, range] of Object.entries(parsed[section] ?? {})) {
      if (typeof range !== "string" || !RANGE_DEP_RE.test(range.trim())) continue;
      if (dep === "typescript" || dep.startsWith("@types/")) continue; // dev tooling ranges are tolerable
      const hit = lineMatches(pkg, new RegExp(`"${dep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}":`))[0];
      findings.push(emit(meta, pkg.rel, hit?.line ?? 1, hit && snippetOf(hit.text)));
    }
  }
  return findings;
}

function checkCiSecurity(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-ci-missing-security-steps")!;
  // Only meaningful for projects that could actually have deps or a server:
  // a bare directory with neither must not be told its CI is missing steps.
  if (!ctx.byRel.has("package.json") && !checkServerPresent(ctx)) return [];
  const workflows = ctx.files.filter((f) => f.rel.startsWith(".github/workflows/"));
  const secRe = /(?:npm|pnpm|yarn)\s+(?:run\s+[\w:.-]+\s+)?audit|gitleaks|trufflehog|secretguard|codeql|osv-scanner/i;
  if (workflows.length > 0 && workflows.some((w) => secRe.test(w.content))) return [];
  const anchor = ctx.byRel.get("package.json");
  const where = workflows[0]?.rel ?? anchor?.rel ?? "package.json";
  return [emit(meta, where, 1, workflows.length === 0 ? "no CI workflow files found" : snippetOf(workflows[0].content.split(/\r?\n/)[0]))];
}

function checkTrustProxy(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-trust-proxy-wide")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    for (const h of lineMatches(f, TRUST_PROXY_TRUE_RE)) {
      findings.push(emit(meta, f.rel, h.line, snippetOf(h.text)));
    }
  }
  return findings;
}

function checkCookieFlags(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-cookie-flags-missing")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    const lines = f.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      // Only real cookie WRITES get flag-checked; reading a Set-Cookie header
      // (e.g. in a test asserting flags) is not a set site.
      if (!COOKIE_WRITE_RE.test(lines[i])) continue;
      const window = lines.slice(i, Math.min(lines.length, i + 4)).join(" ");
      const missing: string[] = [];
      if (!/httpOnly\s*:\s*true/i.test(window)) missing.push("HttpOnly");
      if (!/secure\s*:\s*true/i.test(window)) missing.push("Secure");
      if (!/sameSite\s*:\s*["']?(lax|strict)/i.test(window)) missing.push("SameSite");
      if (missing.length > 0) {
        findings.push({
          ...emit(meta, f.rel, i + 1, snippetOf(lines[i])),
          description: `${meta.description} Missing: ${missing.join(", ")}.`,
        });
      }
    }
  }
  return findings;
}

function checkJwtUnsafe(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-jwt-unsafe-verify")!;
  const findings: Finding[] = [];
  for (const f of sourceFiles(ctx)) {
    const usesJwt = JWT_LIB_RE.test(f.content);
    if (usesJwt && !JWT_ALGS_RE.test(f.content)) {
      const hit = lineMatches(f, JWT_LIB_RE)[0];
      findings.push(emit(meta, f.rel, hit.line, snippetOf(hit.text)));
    }
    for (const h of lineMatches(f, JWT_HEADER_ALG_RE)) {
      findings.push(emit(meta, f.rel, h.line, snippetOf(h.text)));
    }
  }
  return findings;
}

function checkRateLimit(ctx: Ctx): Finding[] {
  const meta = ruleMeta("sk-rate-limit-missing")!;
  const entry = checkServerPresent(ctx);
  if (!entry) return [];
  const src = sourceFiles(ctx);
  const hasRoutes = src.some((f) => STATE_ROUTE_RE.test(f.content) || /\b(?:app|router)\.(get)\s*\(/.test(f.content));
  if (!hasRoutes) return [];
  if (src.some((f) => RATE_LIMIT_RE.test(f.content))) return [];
  const hit = lineMatches(entry, STATE_ROUTE_RE)[0] ?? { line: 1, text: entry.content.split(/\r?\n/)[0] };
  return [emit(meta, entry.rel, hit.line, snippetOf(hit.text))];
}

const CHECKS: Array<(ctx: Ctx) => Finding[]> = [
  checkNoSecurityHeaders,
  checkCors,
  checkNoBodyLimit,
  checkWeakHash,
  checkDebugInProd,
  checkStackLeak,
  checkEnvCommitted,
  checkCsrfMissing,
  checkUnpinned,
  checkCiSecurity,
  checkTrustProxy,
  checkCookieFlags,
  checkJwtUnsafe,
  checkRateLimit,
];

export function auditProject(root: string): AuditResult {
  const files = walkProject(root).map((f) => ({ ...f, rel: f.rel.split(path.sep).join("/") }));
  const ctx: Ctx = { files, byRel: new Map(files.map((f) => [f.rel, f])), skipped: [] };
  const findings: Finding[] = [];
  for (const check of CHECKS) findings.push(...check(ctx));
  findings.sort((a, b) => (a.file === b.file ? a.line - b.line : a.file.localeCompare(b.file)));
  return { findings, filesScanned: files.length, skippedRules: ctx.skipped };
}
