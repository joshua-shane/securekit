/**
 * `create` end-to-end: generation writes real files into a temp dir, and the
 * SECURITY-RELEVANT content of those files is asserted against the emitted
 * source text. The point is that the hardening is wired up in the generated
 * code, not merely claimed by the tool.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { cli, cleanupTmps, createProject, listFiles, mkTmp, readIfExists } from "./helpers.mjs";

after(cleanupTmps);

function readGen(target, rel) {
  const text = readIfExists(path.join(target, rel));
  assert.notEqual(text, null, `generated project must contain ${rel}`);
  return text;
}

/** Drop comment text (full-line and trailing): templates explain rejected
 *  patterns in prose, and absence assertions must apply to CODE, not prose. */
function codeOnly(text) {
  return text
    .replace(/\/\/[^\n]*/g, "")
    .split(/\r?\n/)
    .filter((l) => !/^\s*(\*|\/\*)/.test(l))
    .join("\n");
}

test("create generates a project whose files exist and are non-empty", () => {
  const { target } = createProject("demo-svc");
  const files = listFiles(target);
  assert.ok(files.length >= 18, `expected >=18 files, got ${files.length}`);
  for (const rel of files) {
    const size = fs.statSync(path.join(target, rel)).size;
    assert.ok(size > 0, `${rel} is empty`);
  }
  for (const rel of [
    "package.json",
    "tsconfig.json",
    ".gitignore",
    ".env.example",
    "README.md",
    "src/app.ts",
    "src/index.ts",
    "src/routes.ts",
    "src/config.ts",
    "src/log.ts",
    "src/errors.ts",
    "src/middleware/cors.ts",
    "src/middleware/rateLimit.ts",
    "test/security.test.ts",
    ".securekit.json",
  ]) {
    assert.ok(files.includes(rel), `missing generated file: ${rel}`);
  }
  const pkg = JSON.parse(readGen(target, "package.json"));
  assert.equal(pkg.name, "demo-svc");
  // Every runtime dep exactly pinned (this is what sk-unpinned-deps checks).
  for (const [dep, ver] of Object.entries(pkg.dependencies)) {
    assert.match(ver, /^\d+\.\d+\.\d+$/, `${dep} must be an exact pin, got "${ver}"`);
  }
  const marker = JSON.parse(readGen(target, ".securekit.json"));
  assert.equal(marker.tool, "securekit");
  assert.match(marker.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
});

test("helmet-style security headers are actually wired up", () => {
  const { target } = createProject("hdr-svc");
  const app = readGen(target, "src/app.ts");
  assert.match(app, /import helmet from "helmet"/);
  assert.match(app, /app\.use\(helmet\(\{/);
  assert.match(app, /referrerPolicy/);
  assert.doesNotMatch(app, /contentSecurityPolicy:\s*false\s*}\s*\)\);/, "CSP must not be off in prod");
  assert.match(app, /app\.disable\("x-powered-by"\)/);
});

test("CORS is an explicit allowlist: never wildcard, credentials only for listed origins", () => {
  const { target } = createProject("cors-svc");
  const app = readGen(target, "src/app.ts");
  const cors = readGen(target, "src/middleware/cors.ts");
  assert.match(app, /corsAllowlist\(config\.allowedOrigins\)/);
  assert.doesNotMatch(codeOnly(cors), /["']\*["']/, "no wildcard origin literal in CORS code");
  assert.match(cors, /allow\.has\(origin\)/, "exact-match allowlist");
  assert.match(cors, /Access-Control-Allow-Credentials/, "credentials handled deliberately");
  // credentials header is emitted INSIDE the listed-origin branch, not alongside "*"
  const credIdx = cors.indexOf("Access-Control-Allow-Credentials");
  const listIdx = cors.indexOf("allow.has(origin)");
  assert.ok(listIdx >= 0 && credIdx > listIdx, "Allow-Credentials must sit inside the allowlist branch");
});

test("body size limit and request timeout are set", () => {
  const { target } = createProject("limits-svc");
  const app = readGen(target, "src/app.ts");
  assert.match(app, /express\.json\(\{ limit: "\d+[km]+b" \}\)/i);
  assert.match(app, /express\.urlencoded\(\{[^}]*limit:/);
  const index = readGen(target, "src/index.ts");
  assert.match(index, /server\.requestTimeout = \d+/);
  assert.match(index, /server\.headersTimeout = \d+/);
});

test("input validation is applied at the request boundary", () => {
  const { target } = createProject("zod-svc");
  const routes = readGen(target, "src/routes.ts");
  assert.match(routes, /from "zod"/);
  const parses = routes.match(/\.safeParse\(req\.body\)/g) ?? [];
  assert.ok(parses.length >= 2, `expected validation at every POST, found ${parses.length}`);
  assert.match(routes, /\.strict\(\)/, "schemas reject unknown keys");
  assert.doesNotMatch(routes, /validationValidation/, "typo remnant must not reach generated code");
});

test("session mode: cookie flags HttpOnly/Secure/SameSite are on the cookie write", () => {
  const { target } = createProject("sess-svc", ["--auth", "session"]);
  const session = readGen(target, "src/auth/session.ts");
  const write = session.slice(session.indexOf("res.cookie("));
  const window = write.slice(0, 400);
  assert.match(window, /httpOnly: true/);
  assert.match(window, /secure: true/);
  assert.match(window, /sameSite: "lax"/);
  assert.match(session, /rotateSession/, "session id rotates at login (fixation defense)");
  assert.match(session, /requireCsrf/, "CSRF layer present for cookie-authed state changes");
});

test("jwt mode: algorithm pinned to HS256, alg=none cannot be accepted", () => {
  const { target } = createProject("jwt-svc", ["--auth", "jwt"]);
  const jwt = readGen(target, "src/auth/jwt.ts");
  assert.match(jwt, /const ALG = "HS256"/);
  assert.match(jwt, /declared\.alg !== ALG/);
  assert.doesNotMatch(codeOnly(jwt), /["']jsonwebtoken["']/, "no library that lets callers forget algorithms");
  assert.doesNotMatch(codeOnly(jwt), /algorithms\s*:/, "no configurable algorithm list in code");
  assert.doesNotMatch(codeOnly(jwt), /["']none["']/, 'alg "none" must never appear in code');
  assert.ok(!fs.existsSync(path.join(target, "src/auth/session.ts")));
});

test("password hashing uses scrypt and never md5/sha1 in code", () => {
  const { target } = createProject("pw-svc");
  const pw = readGen(target, "src/auth/passwords.ts");
  assert.match(pw, /scryptSync/);
  assert.match(pw, /randomBytes\(16\)/, "per-password random salt");
  assert.match(pw, /timingSafeEqual/);
  // Weak hashes appear only in comments explaining WHY they were rejected.
  const code = pw
    .split(/\r?\n/)
    .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
    .join("\n");
  assert.doesNotMatch(code, /md5|sha1/i);
  assert.doesNotMatch(code, /createHash\(\s*["'](md5|sha1)["']\)/i);
});

test("error handler never returns stack traces to clients", () => {
  const { target } = createProject("err-svc");
  const errors = readGen(target, "src/errors.ts");
  for (const line of errors.split(/\r?\n/)) {
    if (/res\s*\.\s*(send|json|status)/.test(line)) {
      assert.doesNotMatch(line, /\.stack/, `stack leaked toward client: ${line}`);
    }
  }
  assert.match(errors, /requestId/, "clients get a correlation id, internals stay server-side");
});

test("logger redacts secret-shaped keys by name", () => {
  const { target } = createProject("log-svc");
  const log = readGen(target, "src/log.ts");
  assert.match(log, /REDACT_KEYS/);
  assert.match(log, /\[redacted\]/);
  for (const key of ["password", "token", "authorization", "secret"]) {
    assert.ok(log.toLowerCase().includes('"' + key + '"'), `key "${key}" must be redacted by name`);
  }
});

test(".gitignore covers .env and .env.example carries only placeholders", () => {
  const { target } = createProject("ignore-svc");
  const gi = readGen(target, ".gitignore");
  assert.ok(gi.split(/\r?\n/).includes(".env"), ".gitignore must list .env");
  const example = readGen(target, ".env.example");
  assert.match(example, /REPLACE_ME/);
  assert.doesNotMatch(example, /session_secret\s*=\s*[A-Za-z0-9+/=]{16,}/i);
});

test("health endpoints expose no internals", () => {
  const { target } = createProject("health-svc");
  const routes = readGen(target, "src/routes.ts");
  assert.match(routes, /app\.get\("\/healthz"/);
  assert.match(routes, /app\.get\("\/readyz"/);
  const h = routes.indexOf("/healthz");
  const t = routes.indexOf("/_boom");
  const healthBlock = routes.slice(h, t > h ? t : routes.length);
  assert.ok(h >= 0, "healthz route present");
  assert.doesNotMatch(healthBlock, /process\.(version|env|memoryUsage|uptime|argv|cwd|hrtime)/);
  assert.match(healthBlock, /res\.json\(\{ status: "ok" \}\)/);
  assert.match(healthBlock, /res\.status\(503\)\.json\(\{ status: "unavailable" \}\)/);
});

test("a CI workflow file is emitted and runs the security steps", () => {
  const { target } = createProject("ci-svc");
  const wf = readGen(target, path.join(".github", "workflows", "ci.yml"));
  assert.match(wf, /npm run typecheck/);
  assert.match(wf, /npm run test/);
  assert.match(wf, /npm audit --omit=dev --audit-level=high/);
  assert.match(wf, /gitleaks/, "secret scan step");
});

test("include flags add files and --auth none omits the auth modules", () => {
  const { target } = createProject("none-svc", ["--auth", "none", "--include", "ci,deps,secrets,docker,sarif"]);
  assert.ok(fs.existsSync(path.join(target, "Dockerfile")));
  assert.ok(fs.existsSync(path.join(target, "scripts", "security-selfcheck.mjs")));
  assert.ok(!fs.existsSync(path.join(target, "src/auth")));
  const routes = readGen(target, "src/routes.ts");
  assert.match(routes, /safeParse\(req\.body\)/, "validation stays even without auth");
});

test("create prints the generated file list and the next steps", () => {
  const dir = mkTmp();
  const r = cli(["create", "stdout-svc", "--dir", path.join(dir, "stdout-svc")]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /created \d+ files/);
  assert.match(r.stdout, /src\/app\.ts/);
  assert.match(r.stdout, /next:/);
});
