import { randomUUID } from "node:crypto";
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
  process.stdout.write(JSON.stringify(line) + "\n");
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
