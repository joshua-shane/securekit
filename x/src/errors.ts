import type { Request, Response, NextFunction } from "express";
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
