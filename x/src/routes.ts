import { randomBytes } from "node:crypto";
import type { Express, Request, Response } from "express";
import { z } from "zod";
import { HttpError } from "./errors.js";
import { fixedWindowLimiter } from "./middleware/rateLimit.js";
import { config } from "./config.js";
import { hashPassword, verifyPassword, burnPasswordWork, passwordPolicyIssues } from "./auth/passwords.js";
import { rotateSession, destroySession, getSession, requireAuth, requireCsrf, csrfTokenFor } from "./auth/session.js";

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

// Demo user store, in-memory. Shape only: swap for your real DB.
interface UserRecord { email: string; passwordHash: string }
const users = new Map<string, UserRecord>();
const usersByEmail = new Map<string, string>();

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
  });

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

const RegisterSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(12).max(256),
}).strict();

const LoginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
}).strict();


