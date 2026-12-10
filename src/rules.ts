/**
 * The audit rule registry. This is the single source of truth: the docs
 * generator (scripts/generate-rules-doc.mjs -> docs/RULES.md), the `rules`
 * command and the audit engine all read from here, so documentation cannot
 * drift from the rule set.
 *
 * Severity reflects the worst realistic outcome of the pattern in a service,
 * not theoretical maximums. Confidence reflects how sure we are the code
 * pattern means what we think it means (heuristic line scanning, no AST).
 */
import type { RuleMeta } from "./types.js";

export const AUDIT_RULES: RuleMeta[] = [
  {
    id: "sk-no-security-headers",
    title: "No security headers configured",
    severity: "high",
    confidence: "medium",
    description:
      "The HTTP server is created but no helmet (or equivalent manual security headers) is applied. Missing CSP/HSTS/X-Content-Type-Options headers expose browsers to MIME sniffing, clickjacking and downgrade attacks.",
    remediation:
      "Install helmet with an exact pin and app.use(helmet()) before routes, or set Strict-Transport-Security, X-Content-Type-Options and frame-ancestors manually.",
    referenceUrl: "https://helmetjs.github.io/",
    cwe: "CWE-693",
  },
  {
    id: "sk-cors-wildcard",
    title: "CORS allows any origin",
    severity: "high",
    confidence: "high",
    description:
      "CORS is configured with origin '*' (or cors() with no options, which defaults to '*'). Any website can read responses from this API from a victim's browser.",
    remediation:
      "Configure an explicit allowlist of origins from configuration, e.g. cors({ origin: ALLOWED_ORIGINS }). Never use '*' unless the API is intentionally public and credential-free.",
    referenceUrl: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
    cwe: "CWE-942",
  },
  {
    id: "sk-cors-wildcard-credentials",
    title: "CORS wildcard combined with credentials",
    severity: "critical",
    confidence: "high",
    description:
      "The same CORS config allows any origin AND sends cookies/auth headers (credentials: true). This is the classic CORS-credential-theft shape: an attacker page can make credentialed requests and read the responses.",
    remediation:
      "Replace the wildcard origin with an explicit allowlist. Browsers reject Access-Control-Allow-Origin:* with credentials, so code that 'works around' that by echoing the request Origin is equally broken — reflect only listed origins.",
    referenceUrl: "https://owasp.org/www-community/attacks/CORS_OriginHeaderScraf",
    cwe: "CWE-942",
  },
  {
    id: "sk-no-body-limit",
    title: "Request body parser without size limit",
    severity: "medium",
    confidence: "high",
    description:
      "express.json()/urlencoded() is mounted without a limit option, so the default (or none) lets a client send arbitrarily large bodies — a cheap memory/DoS vector.",
    remediation:
      "Set an explicit limit sized to your largest legitimate payload, e.g. express.json({ limit: '64kb' }).",
    referenceUrl: "https://expressjs.com/en/5x/api-reference.html#json",
    cwe: "CWE-770",
  },
  {
    id: "sk-weak-password-hash",
    title: "MD5/SHA1 used for password or token hashing",
    severity: "critical",
    confidence: "high",
    description:
      "MD5/SHA1 appear in a context mentioning passwords, tokens or secrets. Both are fast hashes: offline cracking of a leaked store is trivial, and neither provides any memory-hardness.",
    remediation:
      "Use argon2id or scrypt (node:crypto scryptSync with N=2^15 or higher) with per-user random salts. Reserve SHA-256 for non-secret material (checksums, non-sensitive API key identifiers).",
    referenceUrl: "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
    cwe: "CWE-327",
  },
  {
    id: "sk-debug-in-prod",
    title: "Debug mode enabled in production config",
    severity: "medium",
    confidence: "medium",
    description:
      "debug: true appears in a config file. Framework debug output leaks stack traces, internal state and sometimes request data to clients and logs.",
    remediation: "Gate debug strictly on an explicit env var and default it to false in production configs.",
    referenceUrl: "https://expressjs.com/en/advanced/best-practice-performance.html#disable-code-smashing",
    cwe: "CWE-489",
  },
  {
    id: "sk-stack-trace-leak",
    title: "Stack traces returned in error responses",
    severity: "high",
    confidence: "high",
    description:
      "An error object's stack (or the raw error) is placed in the response body. Stack traces disclose file layout, library versions and sometimes secrets from environment interpolation.",
    remediation:
      "Send a generic error id to the client; log the full error server-side keyed by that id. Never serialize err.stack into res body.",
    referenceUrl: "https://owasp.org/www-community/attacks/Information_disclosure",
    cwe: "CWE-209",
  },
  {
    id: "sk-env-committed",
    title: ".env file with assignments present in the tree",
    severity: "high",
    confidence: "medium",
    description:
      "A .env file containing KEY=value assignments exists in the project tree. Even if gitignored today, env files are the single most common source of leaked credentials (and they get committed eventually).",
    remediation:
      "Delete the real .env from the working tree, keep a .env.example with non-format-exact placeholders only, and make sure .gitignore covers .env.",
    referenceUrl: "https://12factor.net/config",
    cwe: "CWE-538",
  },
  {
    id: "sk-csrf-missing",
    title: "Cookie-authed state changes without CSRF protection",
    severity: "medium",
    confidence: "medium",
    description:
      "The app sets/uses cookies or sessions and has POST/PUT/PATCH/DELETE routes, but no CSRF token logic is present. SameSite=Lax mitigates but does not eliminate CSRF (subdomain cookie sharing, SameSite-unaware clients).",
    remediation:
      "Add double-submit or synchronizer-token CSRF protection for cookie-authed state changes, or move to a bearer-token (Authorization header) auth scheme that browsers do not attach automatically.",
    referenceUrl: "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    cwe: "CWE-352",
  },
  {
    id: "sk-unpinned-deps",
    title: "Dependency ranges instead of exact pins",
    severity: "low",
    confidence: "high",
    description:
      "package.json dependencies use ^/~/x ranges. A compromised or broken patch upstream can enter builds silently; exact pins plus a lockfile make supply-chain changes explicit.",
    remediation:
      "Pin runtime dependencies to exact versions and commit the lockfile. Renovate/Dependabot then make upgrades reviewed events rather than surprises.",
    referenceUrl: "https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies",
    cwe: "CWE-1104",
  },
  {
    id: "sk-ci-missing-security-steps",
    title: "CI runs no dependency audit or secret scan",
    severity: "low",
    confidence: "medium",
    description:
      "No CI workflow runs a dependency audit (npm audit / pnpm audit / osv-scanner) or a secret scanner. Known-vulnerable deps and committed credentials then reach main silently.",
    remediation:
      "Add a CI step running `npm audit --omit=dev --audit-level=high` (fail the build on high+) and a secret scan (gitleaks, trufflehog or secretguard).",
    referenceUrl: "https://docs.github.com/en/code-security",
  },
  {
    id: "sk-trust-proxy-wide",
    title: "trust proxy enabled for any hop",
    severity: "medium",
    confidence: "high",
    description:
      "app.set('trust proxy', true) trusts X-Forwarded-* from every client, so IP-based rate limiting and audit logs can be spoofed by anyone who sends a forged header.",
    remediation:
      "Trust only the number of proxy hops you actually operate (e.g. trust proxy: 1) or an explicit CIDR list; never `true` on an internet-facing app.",
    referenceUrl: "https://expressjs.com/en/guide/behind-proxies.html",
    cwe: "CWE-290",
  },
  {
    id: "sk-cookie-flags-missing",
    title: "Auth cookie missing HttpOnly/Secure/SameSite",
    severity: "high",
    confidence: "medium",
    description:
      "A cookie is set on an auth/session path without one or more of HttpOnly, Secure, SameSite. Missing HttpOnly means XSS can steal the session; missing Secure means it crosses plaintext HTTP.",
    remediation:
      "Set { httpOnly: true, secure: true, sameSite: 'lax' } (or 'strict' where UX allows) on every auth/session cookie. Note: the secure flag must stay true even in local http dev behind a documented exception, or it will silently ship off.",
    referenceUrl: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies",
    cwe: "CWE-1004",
  },
  {
    id: "sk-jwt-unsafe-verify",
    title: "JWT verification does not pin algorithms",
    severity: "critical",
    confidence: "high",
    description:
      "jwt.verify()/jsonwebtoken is used without an explicit algorithms option, or the code reads the token's declared alg. That is the alg-confusion / alg:none family: an attacker picks the verification algorithm.",
    remediation:
      "Always pass { algorithms: ['HS256'] } (or your one RS family) — never honor the token's header. Better: skip the library and verify with node:crypto against a pinned algorithm, as the securekit template does.",
    referenceUrl: "https://auth0.com/blog/real-world-jwt-attack/",
    cwe: "CWE-347",
  },
  {
    id: "sk-rate-limit-missing",
    title: "No rate limiting on an HTTP server with routes",
    severity: "medium",
    confidence: "medium",
    description:
      "The app registers routes but no rate-limit middleware is present. Login and other expensive endpoints become unthrottled brute-force/DoS targets.",
    remediation:
      "Mount a rate limiter before routes — stricter on auth endpoints — and remember it only sees real client IPs if trust proxy is configured for your actual hop count.",
    referenceUrl: "https://cheatsheetseries.owasp.org/cheatsheets/Rate_Limiting_Cheat_Sheet.html",
    cwe: "CWE-770",
  },
];

export const RULE_IDS: string[] = AUDIT_RULES.map((r) => r.id);

export function ruleMeta(id: string): RuleMeta | undefined {
  return AUDIT_RULES.find((r) => r.id === id);
}
