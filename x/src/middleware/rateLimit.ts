import type { Request, Response, NextFunction } from "express";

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
