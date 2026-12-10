import { z } from "zod";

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
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
  SESSION_SECRET: z.string().min(16).default("REPLACE_ME_NOT_A_REAL_SECRET"),
});

const env = EnvSchema.parse(process.env);

export const config = {
  isProd: env.NODE_ENV === "production",
  port: env.PORT,
  host: env.HOST,
  allowedOrigins: env.ALLOWED_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean),
  trustProxyHops: env.TRUST_PROXY_HOPS,
  signingSecret: env.SESSION_SECRET,
  debug: false,
};
