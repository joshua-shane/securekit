import express from "express";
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
