import type { Request, Response, NextFunction } from "express";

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
