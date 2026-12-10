/**
 * Template: TypeScript sources of the generated service.
 * Every file is written to pass securekit's own audit rules — that is
 * proven by CI (template-verify job), not claimed.
 *
 * Conventions inside these literals: the GENERATED code avoids backtick
 * template strings so this file needs no escaping gymnastics.
 */
import type { TemplateCtx } from "./project.js";
import { hasInclude } from "./project.js";

export function configTs(ctx: TemplateCtx): string {
  const needsSecret = ctx.opts.auth !== "none";
  return `import { z } from "zod";

// Parse-at-the-boundary applies to configuration too: unknown/malformed env
// fails fast at startup instead of degrading a security control silently.
const EnvSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  HOST: z.string().min(1).default("127.0.0.1"),
  // Comma-separated explicit origin allowlist. Empty means no cross-origin
  // caller is allowed. There is deliberately no wildcard escape hatch.
  ALLOWED_ORIGINS: z.string().default(""),
  // Number of proxy hops to trust for X-Forwarded-For. 0 = direct.
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),${
    needsSecret
      ? `
  SESSION_SECRET: z.string().min(16).default("REPLACE_ME_NOT_A_REAL_SECRET"),`
      : ""
  }
});

const env = EnvSchema.parse(process.env);

export const config = {
  isProd: env.NODE_ENV === "production",
  port: env.PORT,
  host: env.HOST,
  allowedOrigins: env.ALLOWED_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean),
  trustProxyHops: env.TRUST_PROXY_HOPS,${
    needsSecret ? `\n  signingSecret: env.SESSION_SECRET,` : ""
  }
  debug: false,
};
`;
}

export function logTs(): string {
  return `import { randomUUID } from "node:crypto";
import type { Request, Response, NextFunction } from "express";

// Keys are redacted BY NAME (case-insensitive) wherever they appear in a
// logged object. Redaction by key name beats regex-on-values: values have no
// stable shape, key names do.
const REDACT_KEYS = new Set([
  "password", "passwd", "pass", "newpassword", "token", "accesstoken",
  "refreshtoken", "secret", "sessionsecret", "authorization", "cookie",
  "set-cookie", "apikey", "api_key", "key", "sid", "sessionid", "csrf",
  "csrftoken", "privatekey",
]);

function scrub(value: unknown, depth: number): unknown {
  if (depth > 6) return "[truncated]";
  if (Array.isArray(value)) return value.map((v) => scrub(v, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = REDACT_KEYS.has(k.toLowerCase()) ? "[redacted]" : scrub(v, depth + 1);
    }
    return out;
  }
  return value;
}

export function log(level: "info" | "warn" | "error", msg: string, fields: Record<string, unknown> = {}): void {
  // scrub() on an object input returns an object; the annotation lets us
  // spread without weakening the redaction logic above.
  const safe = scrub(fields, 0) as Record<string, unknown>;
  const line = { level, time: new Date().toISOString(), msg, ...safe };
  process.stdout.write(JSON.stringify(line) + "\\n");
}

/** Serialize an error for LOGGING ONLY. Stacks stay server-side (errors.ts). */
export function errorFields(err: unknown): { errName: string; errMessage: string; stack?: string } {
  if (err instanceof Error) {
    return { errName: err.name, errMessage: err.message, stack: err.stack };
  }
  return { errName: "unknown", errMessage: String(err) };
}

export function newRequestId(): string {
  return randomUUID();
}

export function requestLogger(req: Request, res: Response, next: NextFunction): void {
  const started = process.hrtime.bigint();
  req.requestId = newRequestId();
  res.on("finish", () => {
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    // Request headers are never logged at all; bodies are opt-in per route.
    log("info", "request", {
      requestId: req.requestId,
      method: req.method,
      url: req.originalUrl,
      status: res.statusCode,
      ms: Math.round(ms * 100) / 100,
    });
  });
  next();
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      requestId?: string;
    }
  }
}
`;
}

export function errorsTs(): string {
  return `import type { Request, Response, NextFunction } from "express";
import { log, errorFields } from "./log.js";

export class HttpError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export function notFound(req: Request, res: Response): void {
  res.status(404).json({ error: { code: "not_found" } });
}

// 4-arg middleware = Express error handler. The full error goes to the
// server-side log keyed by requestId; the client gets a generic code plus
// that id. Never serialize err.stack toward a response (CWE-209).
export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  const requestId = req.requestId ?? "unknown";
  if (err instanceof HttpError) {
    log("warn", "http_error", { requestId, code: err.code, status: err.status, ...errorFields(err) });
    res.status(err.status).json({ error: { code: err.code, message: err.message, requestId } });
    return;
  }
  // Middleware like express.json surface failures as Errors carrying a
  // numeric statusCode (413 payload too large, 400 malformed JSON).
  // Preserve the STATUS, never the message: the raw text can echo input.
  const bag = err as { statusCode?: unknown; status?: unknown };
  const st = typeof bag.statusCode === "number" ? bag.statusCode : typeof bag.status === "number" ? bag.status : null;
  if (st !== null && st >= 400 && st < 600) {
    log("warn", "http_status_error", { requestId, status: st, ...errorFields(err) });
    res.status(st).json({ error: { code: "request_not_accepted", message: "request not accepted", requestId } });
    return;
  }
  log("error", "unhandled_error", { requestId, ...errorFields(err) });
  res.status(500).json({ error: { code: "internal_error", message: "internal error", requestId } });
}
`;
}

export function corsMiddlewareTs(): string {
  return `import type { Request, Response, NextFunction } from "express";

// Hand-rolled instead of the "cors" package: it is ~20 lines of header
// setting, and a dependency we would still have to review for the one
// decision that matters — which origins exist.
//
// Rules encoded here:
//  - exact-match allowlist from config; no wildcard, ever;
//  - credentialed CORS (Allow-Credentials) is emitted ONLY for a listed
//    origin, never with "*", because wildcard+credentials is the canonical
//    CORS theft shape;
//  - Vary: Origin so caches never serve one origin's answer to another.
export function corsAllowlist(allowed: string[]) {
  const allow = new Set(allowed);
  return function corsMiddleware(req: Request, res: Response, next: NextFunction): void {
    const origin = req.headers.origin;
    const listed = origin !== undefined && allow.has(origin);
    if (listed && origin) {
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, Authorization");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
      res.setHeader("Access-Control-Max-Age", "600");
    }
    if (req.method === "OPTIONS") {
      res.status(listed ? 204 : 403).end();
      return;
    }
    next();
  };
}
`;
}

export function rateLimitTs(): string {
  return `import type { Request, Response, NextFunction } from "express";

interface Bucket { count: number; resetAt: number }

// Fixed-window limiter, in-memory, per process. Honest limits:
//  - one process only (multi-instance needs a shared store);
//  - fixed windows allow 2x bursts at boundaries (fine for abuse damping,
//    not for hard quotas).
//
// TRUST PROXY and this limiter are coupled: req.ip is only the real client
// when app.set('trust proxy', N) matches your N proxy hops. With trust proxy
// 0 behind a load balancer, every request shares the LB address (one shared
// bucket); with trust proxy true, anyone can forge X-Forwarded-For and pick
// their own bucket. Set TRUST_PROXY_HOPS to your actual hop count.
export function fixedWindowLimiter(opts: { name: string; windowMs: number; max: number }) {
  const buckets = new Map<string, Bucket>();
  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [k, b] of buckets) if (b.resetAt <= now) buckets.delete(k);
  }, opts.windowMs);
  sweeper.unref();

  return function rateLimit(req: Request, res: Response, next: NextFunction): void {
    const key = opts.name + ":" + (req.ip ?? "unknown");
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || b.resetAt <= now) {
      b = { count: 0, resetAt: now + opts.windowMs };
      buckets.set(key, b);
    }
    b.count += 1;
    if (b.count > opts.max) {
      const retrySec = Math.ceil((b.resetAt - now) / 1000);
      res.setHeader("Retry-After", String(retrySec));
      res.status(429).json({ error: { code: "rate_limited", retryAfterSec: retrySec } });
      return;
    }
    next();
  };
}
`;
}

export function passwordsTs(): string {
  return `import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

// Why scrypt here and what was rejected:
//  - md5/sha1: no salt, no work factor; GPU-cracked in seconds. Never.
//  - bcrypt: 72-byte silent input truncation (passphrases lose their tail)
//    and weaker memory-hardness than modern KDFs.
//  - argon2id: OWASP's first pick, but needs a native dependency.
// scrypt ships with node:crypto, so the store is zero-dependency. Parameters
// follow the OWASP Password Storage Cheat Sheet floor: N=2^15, r=8, p=1 with
// a 16-byte random salt per password.
const N = 32768;
const R = 8;
const P = 1;
const KEY_LEN = 64;
const MAXMEM = 128 * 1024 * 1024;

// NFKC folding before hashing: visually-identical unicode variants of the
// same password should verify the same way (OWASP guidance).
function normalize(password: string): string {
  return password.normalize("NFKC");
}

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(normalize(password), salt, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
  return ["scrypt", String(N), String(R), String(P), salt.toString("hex"), hash.toString("hex")].join("$");
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const params = { N: Number(parts[1]), r: Number(parts[2]), p: Number(parts[3]), maxmem: MAXMEM };
  const salt = Buffer.from(parts[4] ?? "", "hex");
  const expected = Buffer.from(parts[5] ?? "", "hex");
  if (!Number.isFinite(params.N) || salt.length === 0 || expected.length === 0) return false;
  const actual = scryptSync(normalize(password), salt, expected.length, params);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Constant-work on unknown users: run one verification against a burn hash
// so response time does not leak account existence.
const BURN_SALT = randomBytes(16);
const BURN_HASH = scryptSync("not-a-real-password", BURN_SALT, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
export function burnPasswordWork(): void {
  scryptSync("not-a-real-password", BURN_SALT, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
}

export function passwordPolicyIssues(password: string): string[] {
  const issues: string[] = [];
  if (password.length < 12) issues.push("too_short");
  if (password.length > 256) issues.push("too_long");
  if (/^(.)\\1+$/.test(password)) issues.push("repeated_char");
  return issues;
}
void BURN_HASH; // referenced to keep the burn material alive
`;
}

export function sessionTs(): string {
  return `import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Request, Response, NextFunction } from "express";
import { config } from "../config.js";
import { HttpError } from "../errors.js";

// Minimal signed-cookie session with a server-side store. Why hand-rolled:
// express-session drags in cookie-signature + a store abstraction we would
// immediately replace; the security contract (below) is small enough to
// audit in place. Limits: in-memory store = single process, no restart
// persistence. Replace before real traffic.
export interface SessionData {
  userId: string;
  csrfToken: string;
  createdAt: number;
}

const COOKIE_NAME = "sid";
const SESSION_TTL_SEC = 60 * 60 * 8;
const store = new Map<string, SessionData>();

function sign(id: string): string {
  return createHmac("sha256", config.signingSecret).update(id).digest("base64url");
}

function constantTimeEq(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Flags on the session cookie — the whole point of this file:
 *  httpOnly: XSS cannot read the session id;
 *  secure: never crosses plaintext HTTP (kept true even for local dev —
 *          browsers treat http://localhost as a secure context, and a
 *          config-gated flag is how Secure ends up off in production);
 *  sameSite lax: browsers drop the cookie on cross-site POSTs, which is the
 *          first line of CSRF defense (csrf.ts is the second). */
function cookieOptions(maxAgeSec: number) {
  return {
    maxAge: maxAgeSec * 1000,
    httpOnly: true,
    secure: true,
    sameSite: "lax" as const,
    path: "/",
  };
}

function readSid(req: Request): string | null {
  const raw = req.headers.cookie ?? "";
  for (const part of raw.split(";")) {
    const eq = part.trim().indexOf("=");
    if (eq < 0) continue;
    if (part.trim().slice(0, eq) !== COOKIE_NAME) continue;
    const value = part.trim().slice(eq + 1);
    const dot = value.lastIndexOf(".");
    if (dot <= 0) return null;
    const id = value.slice(0, dot);
    const sig = value.slice(dot + 1);
    if (!constantTimeEq(sig, sign(id))) return null;
    return store.has(id) ? id : null;
  }
  return null;
}

function issueCookie(req: Request, res: Response, userId: string): SessionData {
  const id = randomBytes(32).toString("hex");
  const session: SessionData = {
    userId,
    csrfToken: randomBytes(24).toString("base64url"),
    createdAt: Date.now(),
  };
  store.set(id, session);
  // Session fixation defense: login ALWAYS mints a brand-new id (see
  // rotateSession); an id an attacker may have planted can never become
  // authenticated.
  // Flags are inlined at the set site (not behind a helper) so review — and
  // securekit's own audit — can see HttpOnly/Secure/SameSite adjacent to the
  // cookie write. secure stays true even for local dev: a config-gated flag
  // is how Secure ends up off in production.
  res.cookie(COOKIE_NAME, id + "." + sign(id), {
    httpOnly: true, // XSS cannot read the session id
    secure: true,   // never crosses plaintext HTTP
    sameSite: "lax", // browsers drop the cookie on cross-site POSTs (CSRF layer 1)
    maxAge: SESSION_TTL_SEC * 1000,
    path: "/",
  });
  return session;
}

export function rotateSession(req: Request, res: Response, userId: string): SessionData {
  const old = readSid(req);
  if (old) store.delete(old);
  return issueCookie(req, res, userId);
}

export function destroySession(req: Request, res: Response): void {
  const id = readSid(req);
  if (id) store.delete(id);
  res.clearCookie(COOKIE_NAME, cookieOptions(0));
}

export function getSession(req: Request): SessionData | null {
  const id = readSid(req);
  if (!id) return null;
  return store.get(id) ?? null;
}

export function requireAuth(req: Request, _res: Response, next: NextFunction): void {
  const session = getSession(req);
  if (!session) throw new HttpError(401, "unauthorized", "authentication required");
  req.session = session;
  next();
}

/** Double-submit-ish CSRF: token lives server-side in the session, the SPA
 * echoes it in X-CSRF-Token. A cross-site page cannot read it (httpOnly +
 * no CORS for unknown origins) so it cannot forge the pair. SameSite=lax
 * already blocks most cross-site POSTs; this covers the rest, because
 * SameSite is a mitigation, not a boundary. */
export function requireCsrf(req: Request, _res: Response, next: NextFunction): void {
  const session = req.session ?? getSession(req);
  if (!session) throw new HttpError(401, "unauthorized", "authentication required");
  const given = req.headers["x-csrf-token"];
  if (typeof given !== "string" || !constantTimeEq(given, session.csrfToken)) {
    throw new HttpError(403, "csrf_failed", "missing or invalid CSRF token");
  }
  next();
}

export function csrfTokenFor(req: Request): string {
  const session = req.session ?? getSession(req);
  if (!session) throw new HttpError(401, "unauthorized", "authentication required");
  return session.csrfToken;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      session?: SessionData;
    }
  }
}
`;
}

export function jwtTs(ctx: TemplateCtx): string {
  return `import { createHmac, timingSafeEqual } from "node:crypto";
${ctx.opts.auth === "jwt" ? `import { config } from "../config.js";\n` : `import { config } from "../config.js";`}

// Minimal HS256 JWT, hand-rolled instead of "jsonwebtoken". Why:
//  - jsonwebtoken's verify() REQUIRES you to pass { algorithms: [...] };
//    forgetting it is the alg-confusion / alg:none family of CVEs. A verifier
//    with the algorithm pinned by construction cannot get that wrong.
//  - the whole token path here is ~60 lines, reviewable in one screen.
// Tradeoff to know: bearer tokens cannot be revoked server-side before exp.
// Keep TTL short (15 min here) and this is access tokens only — refresh
// flows are out of scope for a starter.

const ALG = "HS256";
const ACCESS_TTL_SEC = 15 * 60;

function b64url(data: Buffer): string {
  return data.toString("base64url");
}

function hmac(data: string): string {
  return b64url(createHmac("sha256", config.signingSecret).update(data).digest());
}

export function signAccessToken(claims: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(Buffer.from(JSON.stringify({ alg: ALG, typ: "JWT" })));
  const body = b64url(Buffer.from(JSON.stringify({ ...claims, iat: now, exp: now + ACCESS_TTL_SEC })));
  const unsigned = header + "." + body;
  return unsigned + "." + hmac(unsigned);
}

export interface JwtClaims {
  sub: string;
  exp: number;
  [key: string]: unknown;
}

export function verifyAccessToken(token: string): JwtClaims | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  if (!header || !body || !sig) return null;

  // The token's declared alg is NOT consulted for the crypto decision: we
  // verify against HS256 unconditionally. Checking it anyway makes the
  // mismatch explicit in code review.
  let declared: { alg?: unknown };
  try {
    declared = JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (declared.alg !== ALG) return null; // "none" and every substitution die here

  const expected = hmac(header + "." + body);
  const a = Buffer.from(sig);
  const e = Buffer.from(expected);
  if (a.length !== e.length || !timingSafeEqual(a, e)) return null;

  let claims: unknown;
  try {
    claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (typeof claims !== "object" || claims === null) return null;
  const c = claims as Partial<JwtClaims>;
  if (typeof c.sub !== "string" || typeof c.exp !== "number") return null;
  if (c.exp < Math.floor(Date.now() / 1000)) return null; // expired
  return c as JwtClaims;
}
`;
}
