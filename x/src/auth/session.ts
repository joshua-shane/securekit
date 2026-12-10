import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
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
