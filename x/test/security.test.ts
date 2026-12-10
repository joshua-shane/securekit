import { test, before, after } from "node:test";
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

test("boundary validation rejects unknown keys and bad types", async () => {
  // /auth/register needs no session: it is the parse-at-the-boundary demo.
  const res = await fetch(url("/auth/register"), {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "not-an-email", password: "x", admin: true }),
  });
  assert.equal(res.status, 400);
  const body = (await res.json()) as { error: { code: string } };
  assert.equal(body.error.code, "invalid_input");
});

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
});
