/**
 * Template: app wiring, routes, bootstrap and the security test-suite of the
 * generated project. Mode-dependent pieces are assembled here.
 */
import type { TemplateCtx } from "./project.js";

export function appTs(): string {
  return `import express from "express";
import helmet from "helmet";
import { config } from "./config.js";
import { requestLogger } from "./log.js";
import { errorHandler, notFound } from "./errors.js";
import { corsAllowlist } from "./middleware/cors.js";
import { fixedWindowLimiter } from "./middleware/rateLimit.js";
import { registerRoutes } from "./routes.js";

// Middleware ORDER is part of the security model:
// headers -> CORS -> body caps -> logging -> rate limit -> routes -> errors.
export function createApp(): express.Express {
  const app = express();
  app.disable("x-powered-by");

  // Trust exactly N proxy hops (from TRUST_PROXY_HOPS, default 0 = none).
  // 'true' would let any client spoof X-Forwarded-For and choose its own
  // rate-limit bucket; 0 behind your LB collapses all clients into one.
  app.set("trust proxy", config.trustProxyHops);

  // CSP on by default in prod; relaxed locally so dev tooling is usable.
  app.use(helmet({
    contentSecurityPolicy: config.isProd ? undefined : false,
    referrerPolicy: { policy: "no-referrer" },
  }));

  app.use(corsAllowlist(config.allowedOrigins));

  // Hard body caps BEFORE parsing: a JSON DoS should cost the attacker an
  // HTTP request, not your heap. Size to your largest legitimate payload.
  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: false, limit: "32kb" }));

  app.use(requestLogger);
  app.use(fixedWindowLimiter({ name: "global", windowMs: 60_000, max: 120 }));

  registerRoutes(app);

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
`;
}

export function routesTs(ctx: TemplateCtx): string {
  const auth = ctx.opts.auth;
  const imports = [
    `import type { Express, Request, Response } from "express";`,
    `import { z } from "zod";`,
    `import { HttpError } from "./errors.js";`,
    `import { fixedWindowLimiter } from "./middleware/rateLimit.js";`,
    `import { config } from "./config.js";`,
  ];
  if (auth === "session") {
    imports.push(
      `import { hashPassword, verifyPassword, burnPasswordWork, passwordPolicyIssues } from "./auth/passwords.js";`,
      `import { rotateSession, destroySession, getSession, requireAuth, requireCsrf, csrfTokenFor } from "./auth/session.js";`
    );
  } else if (auth === "jwt") {
    imports.push(
      `import { hashPassword, verifyPassword, burnPasswordWork, passwordPolicyIssues } from "./auth/passwords.js";`,
      `import { signAccessToken, verifyAccessToken } from "./auth/jwt.js";`,
      `import type { NextFunction } from "express";`
    );
  }

  const statefulStore = auth !== "none"
    ? `
// Demo user store, in-memory. Shape only: swap for your real DB.
interface UserRecord { email: string; passwordHash: string }
const users = new Map<string, UserRecord>();
const usersByEmail = new Map<string, string>();
`
    : "";

  const authRoutes = (() => {
    if (auth === "session") {
      return `
  // ---- session auth (cookie) ----
  app.post("/auth/register", authLimiter, (req: Request, res: Response) => {
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) throw new HttpError(400, "invalid_input", "invalid registration payload");
    const pwIssues = passwordPolicyIssues(parsed.data.password);
    if (pwIssues.length > 0) throw new HttpError(400, "weak_password", "password fails policy: " + pwIssues.join(","));
    const email = parsed.data.email.toLowerCase();
    if (usersByEmail.has(email)) throw new HttpError(409, "email_taken", "email already registered");
    const id = "u_" + randomBytes(8).toString("hex");
    users.set(id, { email, passwordHash: hashPassword(parsed.data.password) });
    usersByEmail.set(email, id);
    res.status(201).json({ userId: id });
  });

  app.post("/auth/login", authLimiter, (req: Request, res: Response) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) throw new HttpError(400, "invalid_input", "invalid login payload");
    const id = usersByEmail.get(parsed.data.email.toLowerCase());
    const record = id ? users.get(id) : undefined;
    if (!record) {
      // Same CPU cost as a real verify: timing must not reveal existence.
      burnPasswordWork();
      throw new HttpError(401, "invalid_credentials", "invalid email or password");
    }
    if (!verifyPassword(parsed.data.password, record.passwordHash)) {
      throw new HttpError(401, "invalid_credentials", "invalid email or password");
    }
    // Session FIXATION defense: rotate mints a brand-new id bound to this
    // user; any id planted beforehand dies with the old anonymous session.
    const session = rotateSession(req, res, id ?? "");
    res.json({ userId: id, csrfToken: session.csrfToken });
  });

  app.get("/auth/csrf", requireAuth, (req: Request, res: Response) => {
    res.json({ csrfToken: csrfTokenFor(req) });
  });

  app.post("/auth/logout", requireAuth, requireCsrf, (req: Request, res: Response) => {
    destroySession(req, res);
    res.json({ status: "logged_out" });
  });

  app.get("/auth/me", requireAuth, (req: Request, res: Response) => {
    res.json({ userId: req.session?.userId ?? null });
  });

  // Example of a cookie-authed state change guarded by CSRF.
  app.post("/api/items", requireAuth, requireCsrf, (req: Request, res: Response) => {
    const parsed = CreateItem.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: { code: "invalid_input", issues: validationIssues(parsed.error) } });
      return;
    }
    res.status(201).json({ created: parsed.data, by: req.session?.userId });
  });`;
    }
    if (auth === "jwt") {
      return `
  // ---- bearer-token auth (JWT, HS256 pinned) ----
  app.post("/auth/register", authLimiter, (req: Request, res: Response) => {
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) throw new HttpError(400, "invalid_input", "invalid registration payload");
    const pwIssues = passwordPolicyIssues(parsed.data.password);
    if (pwIssues.length > 0) throw new HttpError(400, "weak_password", "password fails policy: " + pwIssues.join(","));
    const email = parsed.data.email.toLowerCase();
    if (usersByEmail.has(email)) throw new HttpError(409, "email_taken", "email already registered");
    const id = "u_" + randomBytes(8).toString("hex");
    users.set(id, { email, passwordHash: hashPassword(parsed.data.password) });
    usersByEmail.set(email, id);
    res.status(201).json({ userId: id });
  });

  app.post("/auth/login", authLimiter, (req: Request, res: Response) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) throw new HttpError(400, "invalid_input", "invalid login payload");
    const id = usersByEmail.get(parsed.data.email.toLowerCase());
    const record = id ? users.get(id) : undefined;
    if (!record) {
      burnPasswordWork();
      throw new HttpError(401, "invalid_credentials", "invalid email or password");
    }
    if (!verifyPassword(parsed.data.password, record.passwordHash)) {
      throw new HttpError(401, "invalid_credentials", "invalid email or password");
    }
    res.json({ accessToken: signAccessToken({ sub: id ?? "" }), tokenType: "Bearer", expiresIn: 900 });
  });

  function bearerAuth(req: Request, _res: Response, next: NextFunction): void {
    const header = req.headers.authorization;
    if (!header || !header.startsWith("Bearer ")) throw new HttpError(401, "unauthorized", "bearer token required");
    const claims = verifyAccessToken(header.slice(7));
    if (!claims) throw new HttpError(401, "unauthorized", "invalid or expired token");
    req.claims = claims;
    next();
  }

  app.get("/auth/me", bearerAuth, (req: Request, res: Response) => {
    res.json({ userId: req.claims?.sub ?? null });
  });

  app.post("/api/items", bearerAuth, (req: Request, res: Response) => {
    const parsed = CreateItem.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: { code: "invalid_input", issues: validationIssues(parsed.error) } });
      return;
    }
    res.status(201).json({ created: parsed.data, by: req.claims?.sub });
  });`;
    }
    return `
  app.post("/api/items", (req: Request, res: Response) => {
    const parsed = CreateItem.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: { code: "invalid_input", issues: validationIssues(parsed.error) } });
      return;
    }
    res.status(201).json({ created: parsed.data });
  });`;
  })();

  const schemas = auth !== "none"
    ? `
const RegisterSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(12).max(256),
}).strict();

const LoginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
}).strict();
`
    : "";

  const extraImports = auth === "session" || auth === "jwt" ? `import { randomBytes } from "node:crypto";\n` : "";

  const bearerDecl = auth === "jwt"
    ? `
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      claims?: { sub: string; exp: number };
    }
  }
}
`
    : "";

  return `${extraImports}${imports.join("\n")}

let ready = false;
export function setReady(value: boolean): void {
  ready = value;
}

// Parse-at-the-boundary: every external shape is validated where it enters,
// .strict() rejects unknown keys, downstream code only ever sees parsed data.
const CreateItem = z.object({
  sku: z.string().min(1).max(64),
  quantity: z.number().int().min(1).max(1000),
}).strict();

function validationIssues(error: z.ZodError): Array<{ path: string; code: string }> {
  return error.issues.map((i) => ({ path: i.path.join("."), code: String(i.code) }));
}

// Stricter budget for credential endpoints: brute force must be expensive.
const authLimiter = fixedWindowLimiter({ name: "auth", windowMs: 60_000, max: 20 });
${statefulStore}
export function registerRoutes(app: Express): void {
  // Health/readiness carry NO internals: no version, uptime, memory, or
  // dependency data. These endpoints routinely sit outside your auth
  // boundary (LBs, kube probes, sometimes the open internet).
  app.get("/healthz", (_req: Request, res: Response) => {
    res.json({ status: "ok" });
  });
  app.get("/readyz", (_req: Request, res: Response) => {
    if (!ready) {
      res.status(503).json({ status: "unavailable" });
      return;
    }
    res.json({ status: "ready" });
  });
${authRoutes}

  // This guard reads config.isProd from the GENERATED ./config.js (imported
  // above): it is runtime code in the emitted file, not a generation-time
  // decision — all auth modes get the route outside production.
  if (!config.isProd) {
    // Synthetic failure route so the error handler's no-stack guarantee is
    // testable (test/security.test.ts). Not mounted in production.
    app.get("/_boom", () => {
      throw new Error("synthetic failure for error-handler test");
    });
  }
}
${schemas}
${bearerDecl}
`;
}

export function indexTs(): string {
  return `import { createApp } from "./app.js";
import { config } from "./config.js";
import { setReady } from "./routes.js";
import { log } from "./log.js";

const app = createApp();
const server = app.listen(config.port, config.host, () => {
  setReady(true);
  log("info", "listening", { port: config.port, host: config.host });
});

// Socket-level timeouts cap slow-client (slowloris-style) exposure. Numbers
// assume a typical cloud LB idle timeout around 60s; tune to your edge.
server.requestTimeout = 15_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 65_000;

// Graceful shutdown: flip readiness to 503 FIRST so the load balancer stops
// routing, drain in-flight requests, force-close after a bounded deadline.
function shutdown(signal: string): void {
  setReady(false);
  log("info", "shutdown_begin", { signal });
  const force = setTimeout(() => {
    log("error", "shutdown_forced");
    server.closeAllConnections();
    process.exit(1);
  }, 10_000);
  force.unref();
  server.close(() => {
    log("info", "shutdown_complete");
    process.exit(0);
  });
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
`;
}

export function securityTestTs(ctx: TemplateCtx): string {
  const auth = ctx.opts.auth;
  const modeTests = (() => {
    if (auth === "session") {
      return `
test("session cookie carries HttpOnly, Secure, SameSite=lax", async () => {
  const email = "cookie-" + Date.now() + "@example.com";
  const reg = await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  assert.equal(reg.status, 201);
  const login = await fetch(url("/auth/login"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  assert.equal(login.status, 200);
  const raw = login.headers.get("set-cookie") ?? "";
  assert.match(raw, /HttpOnly/i);
  assert.match(raw, /Secure/i);
  assert.match(raw, /SameSite=Lax/i);
});

test("login rotates the session id (fixation defense)", async () => {
  const email = "rotate-" + Date.now() + "@example.com";
  await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const first = await fetch(url("/auth/login"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const second = await fetch(url("/auth/login"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const sid = (r: Response) => (r.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  assert.ok(sid(first).length > 0 && sid(second).length > 0);
  assert.notEqual(sid(first), sid(second));
});

test("cookie-authed POST without CSRF token is rejected", async () => {
  const email = "csrf-" + Date.now() + "@example.com";
  await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const login = await fetch(url("/auth/login"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  const body = JSON.stringify({ sku: "abc", quantity: 1 });
  const noCsrf = await fetch(url("/api/items"), {
    method: "POST", headers: { "content-type": "application/json", cookie }, body,
  });
  assert.equal(noCsrf.status, 403);
  const { csrfToken } = (await login.json()) as { csrfToken: string };
  const withCsrf = await fetch(url("/api/items"), {
    method: "POST", headers: { "content-type": "application/json", cookie, "x-csrf-token": csrfToken }, body,
  });
  assert.equal(withCsrf.status, 201);
});

test("password hashing uses scrypt, never a fast hash", async () => {
  const { hashPassword, verifyPassword } = await import("../src/auth/passwords.js");
  const stored = hashPassword("correct-horse-battery");
  assert.ok(stored.startsWith("scrypt$"));
  assert.ok(verifyPassword("correct-horse-battery", stored));
  assert.ok(!verifyPassword("wrong-horse-battery", stored));
});`;
    }
    if (auth === "jwt") {
      return `
test("login returns a bearer token accepted by /auth/me", async () => {
  const email = "jwt-" + Date.now() + "@example.com";
  await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const login = await fetch(url("/auth/login"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, password: "correct-horse-battery" }),
  });
  const { accessToken } = (await login.json()) as { accessToken: string };
  const me = await fetch(url("/auth/me"), { headers: { authorization: "Bearer " + accessToken } });
  assert.equal(me.status, 200);
});

test("alg=none and tampered tokens are rejected", async () => {
  const { verifyAccessToken } = await import("../src/auth/jwt.js");
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const forged = b64({ alg: "none", typ: "JWT" }) + "." + b64({ sub: "attacker", exp: Math.floor(Date.now() / 1000) + 9999 }) + ".";
  assert.equal(verifyAccessToken(forged), null);
  assert.equal(verifyAccessToken("a.b.c"), null);
  assert.equal(verifyAccessToken("not-a-token"), null);
});

test("expired tokens are rejected even with a valid signature", async () => {
  const { createHmac } = await import("node:crypto");
  const { verifyAccessToken } = await import("../src/auth/jwt.js");
  const { config } = await import("../src/config.js");
  const b64 = (buf: Buffer) => buf.toString("base64url");
  const header = b64(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64(Buffer.from(JSON.stringify({ sub: "u_1", exp: Math.floor(Date.now() / 1000) - 10 })));
  const sig = b64(createHmac("sha256", config.signingSecret).update(header + "." + body).digest());
  assert.equal(verifyAccessToken(header + "." + body + "." + sig), null);
});`;
    }
    return `
test("password module absent by design with --auth none", async () => {
  const fs = await import("node:fs");
  assert.equal(fs.existsSync(new URL("../src/auth/passwords.js", import.meta.url)), false);
});`;
  })();

  // Boundary-validation probe for the shared security test: with auth modes
  // the probe runs at /auth/register (an UNAUTHENTICATED route that still
  // parses-at-the-boundary); with --auth none, /api/items is the boundary.
  const boundaryTest = auth === "none"
    ? `test("boundary validation rejects unknown keys and bad types", async () => {
  const res = await fetch(url("/api/items"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ sku: "ok", quantity: -5, admin: true }),
  });
  assert.equal(res.status, 400);
  const body = (await res.json()) as { error: { code: string } };
  assert.equal(body.error.code, "invalid_input");
});`
    : `test("boundary validation rejects unknown keys and bad types", async () => {
  // /auth/register needs no session: it is the parse-at-the-boundary demo.
  const res = await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "not-an-email", password: "x", admin: true }),
  });
  assert.equal(res.status, 400);
  const body = (await res.json()) as { error: { code: string } };
  assert.equal(body.error.code, "invalid_input");
});`;

  return `import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";

// Environment MUST be fixed before config.js is imported (it validates env
// at load time — that is the point).
process.env.NODE_ENV = "test";
process.env.ALLOWED_ORIGINS = "http://localhost:5173";
process.env.SESSION_SECRET = "test-only-secret-value-long-enough";

const { createApp } = await import("../src/app.js");

let server: Server;
let base = "";
function url(path: string): string {
  return base + path;
}

before(async () => {
  server = createApp().listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));
  base = "http://127.0.0.1:" + String((server.address() as AddressInfo).port);
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test("helmet security headers are actually set", async () => {
  const res = await fetch(url("/healthz"));
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.ok(res.headers.get("strict-transport-security"));
  assert.equal(res.headers.get("x-powered-by"), null);
});

test("CORS: unlisted origin gets no allow header", async () => {
  const res = await fetch(url("/healthz"), { headers: { origin: "http://evil-cors-probe.example" } });
  assert.equal(res.headers.get("access-control-allow-origin"), null);
});

test("CORS: allowlisted origin is reflected exactly", async () => {
  const res = await fetch(url("/healthz"), { headers: { origin: "http://localhost:5173" } });
  assert.equal(res.headers.get("access-control-allow-origin"), "http://localhost:5173");
});

test("oversized JSON bodies are rejected with 413", async () => {
  const huge = { email: "a@b.example", note: "x".repeat(80_000) };
  const res = await fetch(url("/api/items"), {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(huge),
  });
  assert.equal(res.status, 413);
});

${boundaryTest}

test("health endpoints expose no internals", async () => {
  for (const path of ["/healthz", "/readyz"]) {
    const body = (await (await fetch(url(path))).json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(body).sort(), ["status"]);
  }
});

test("error responses carry a requestId but never a stack", async () => {
  const res = await fetch(url("/_boom"));
  assert.equal(res.status, 500);
  const text = await res.text();
  const body = JSON.parse(text) as { error: { code: string; requestId: string } };
  assert.equal(body.error.code, "internal_error");
  assert.ok(body.error.requestId.length > 0);
  assert.ok(!text.includes("at ") || !text.includes(".ts"), "stack frames leaked");
  assert.ok(!text.includes("dist"));
});

test("rate limiter blocks after its budget", async () => {
  const { fixedWindowLimiter } = await import("../src/middleware/rateLimit.js");
  const limiter = fixedWindowLimiter({ name: "unit", windowMs: 60_000, max: 3 });
  let passed = 0;
  let lastStatus = 0;
  const fakeRes = {
    statusCode: 0,
    setHeader() { return this; },
    status(code: number) { this.statusCode = code; lastStatus = code; return this; },
    json() { return this; },
  };
  for (let i = 0; i < 5; i++) {
    const req = { ip: "203.0.113.7" };
    let nextCalled = false;
    limiter(req as never, fakeRes as never, () => { nextCalled = true; });
    if (nextCalled) passed++; else break;
  }
  assert.equal(passed, 3);
  assert.equal(lastStatus, 429);
});

test("logger redacts secret-shaped keys by name", async () => {
  const chunks: string[] = [];
  const orig = process.stdout.write.bind(process.stdout);
  (process.stdout as unknown as { write(s: string): boolean }).write = ((s: string) => { chunks.push(s); return true; }) as never;
  try {
    const { log } = await import("../src/log.js");
    log("info", "probe", { password: "hunter2-should-not-appear", token: "abc", user: { email: "a@b.example" } });
  } finally {
    (process.stdout as unknown as { write(s: string): boolean }).write = orig as never;
  }
  const out = chunks.join("");
  assert.ok(out.includes("[redacted]"), "secret key was not redacted");
  assert.ok(!out.includes("hunter2"), "password value leaked into logs");
  assert.ok(out.includes("a@b.example"), "non-secret field was over-redacted");
});
${modeTests}
`;
}
