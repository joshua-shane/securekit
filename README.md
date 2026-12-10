# securekit

[![CI](https://github.com/joshua-shane/securekit/actions/workflows/ci.yml/badge.svg)](https://github.com/joshua-shane/securekit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A secure-defaults scaffolder for Node/TypeScript services: `create` generates a
hardened Express starter, `audit` scores existing projects against the same
rule set, `doctor` verifies a generated project still holds up. Zero runtime
dependencies.

## What it does

- **`create`** — generates an Express 5 + TypeScript service whose defaults are
  the secure choices: helmet headers, exact-match CORS allowlist (never
  wildcard), capped body sizes, socket/request timeouts, zod parse-at-the-boundary,
  scrypt password hashing, session cookies with `HttpOnly`/`Secure`/`SameSite`
  **or** HS256-pinned JWTs (no `alg: none` path), a stack-free error handler,
  name-based log redaction, a `.gitignore` that covers `.env`, a
  no-internals health endpoint, a CI workflow, and a security test-suite that
  proves all of it by running against the live server.
- **`audit`** — scans an existing project for 15 concrete insecure patterns
  (see `securekit rules` or `npm run docs:rules`) and emits text, JSON, or
  SARIF 2.1.0 for GitHub Code Scanning.
- **`doctor`** — audit plus meta-checks: the generation marker, dependency-pin
  drift against `templates/compat.json`, and a loud staleness warning when the
  templates have not been end-to-end verified recently.

## What it does NOT do

Read this before trusting anything generated here.

- **Generated templates age.** A pattern that was best practice when
  `compat.json` was last verified can become insecure afterwards — a CVE in a
  pinned dependency, a browser semantics change, a new attack on the auth
  scheme. This tool **cannot detect that a pattern became insecure after its
  last-verified date**. The staleness warning tells you nobody has *proven* the
  templates still work; it is a mitigation, not a fix. The verification is the
  CI `template-verify` job, which you should consider running yourself before
  shipping (`securekit doctor` on a fresh project).
- **Scaffolding secure defaults is not a security review.** It checks for ~15
  code shapes. It does not read your business logic, your authorization model,
  or your deployment.
- **It cannot know your application's threat model.** Whether your service is
  public or internal, behind a CDN or directly exposed, holding PII or
  bookkeeping data — the templates make one reasonable choice for a common
  case, not *your* case.
- **A generated auth pattern is not an access-control design.** `requireAuth`
  proves *who*; deciding *what they may do* per endpoint is still on you.

## Install

```sh
# from a checkout
npm ci && npm run build && npm link   # provides `securekit`
# or without installing, from a checkout:
node dist/cli.js <command> ...
```

(Not published to npm yet; see Roadmap.)

## Quickstart

Everything below is real output from a real run.

```sh
$ node dist/cli.js create quickstart-api --dir /tmp/sk-readme/quickstart-api
created 19 files in C:\Users\JOSHUA~1\AppData\Local\Temp\sk-readme\quickstart-api
  package.json
  tsconfig.json
  .gitignore
  .env.example
  README.md
  src/config.ts
  src/app.ts
  src/index.ts
  src/routes.ts
  src/log.ts
  src/errors.ts
  src/middleware/cors.ts
  src/middleware/rateLimit.ts
  test/security.test.ts
  src/auth/passwords.ts
  src/auth/session.ts
  .github/workflows/ci.yml
  LICENSE
  .securekit.json
auth mode: session, pm: npm, includes: ci,deps,secrets
next: cd .../quickstart-api && cp .env.example .env && npm install && npm test
```

Inside the generated project (install, compile, run its own security tests):

```text
added 79 packages in 3s
ℹ tests 13
ℹ pass 13
ℹ fail 0
```

Audit the generated project — the tool must pass on its own output:

```sh
$ node dist/cli.js audit /tmp/sk-readme/quickstart-api
No findings. (18 files scanned)
```

Audit an insecure example project (ships in `examples/bad-project`):

```sh
$ node dist/cli.js audit examples/bad-project
SEVERITY  RULE                              LOCATION
────────────────────────────────────────────────────────────────────────
high      sk-env-committed                  .env:3
                                            .env file with assignments present in the tree
                                            # values redacted
low       sk-ci-missing-security-steps      package.json:1
                                            CI runs no dependency audit or secret scan
                                            no CI workflow files found
low       sk-unpinned-deps                  package.json:11
                                            Dependency ranges instead of exact pins
                                            "express": "^4.19.2",
...
────────────────────────────────────────────────────────────────────────
19 findings (3 critical, 5 high, 5 medium, 6 low) across 6 files
$ echo $?
1
```

## Commands

| Command | What it does |
| --- | --- |
| `securekit create <name>` | Generate a hardened service in `./<name>` |
| `securekit audit [dir]` | Run the 15-rule audit against `dir` (default `.`) |
| `securekit doctor [dir]` | Audit + generation marker + pin-drift + template staleness |
| `securekit rules` | List the rule registry (`--json` for machines) |
| `securekit --help` / `--version` | Usage / version |

### `create` flags

| Flag | Values | Default | Notes |
| --- | --- | --- | --- |
| `--dir <path>` | any path | `./<name>` | must be empty unless `--force` |
| `--framework <id>` | `express` | `express` | only express is implemented |
| `--auth <mode>` | `session` \| `jwt` \| `none` | `session` | see Security decisions |
| `--pm <id>` | `npm` \| `pnpm` \| `yarn` | `npm` | affects the generated CI |
| `--license <id>` | `mit` \| `none` | `mit` | |
| `--include <list>` | `ci,deps,secrets,lint,docker,sarif` | `ci,deps,secrets` | opt-in extra files |
| `--force` | — | off | write into a non-empty dir |

### `audit` / `doctor` flags

| Flag | Values | Default | Notes |
| --- | --- | --- | --- |
| `--format <id>` | `text` \| `json` \| `sarif` | `text` | `doctor` supports text/json |
| `--output <file>` | path | stdout | for machine-readable reports |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success; `audit`/`doctor` clean |
| 1 | `audit`/`doctor` found issues (that is the point of running them in CI) |
| 2 | usage error, invalid option value, bad target path, or a **failed generation** — never a silent 0 |

## What each generated file is for

| File (under the generated project) | Purpose |
| --- | --- |
| `src/app.ts` | middleware order: headers → CORS → body caps → logging → rate limit → routes → errors |
| `src/config.ts` | env parsed and validated at startup via zod; unknown keys fail fast |
| `src/index.ts` | bootstrap, socket timeouts (slow-client cap), graceful shutdown |
| `src/routes.ts` | health/readiness (no internals), auth routes, zod-validated examples |
| `src/log.ts` | JSON logger; redacts `password`/`token`/`authorization`/… by key name |
| `src/errors.ts` | error handler: requestId to the client, stack only to the server log |
| `src/middleware/cors.ts` | exact-match origin allowlist; credentials only for listed origins |
| `src/middleware/rateLimit.ts` | fixed-window limiter, keyed on `req.ip` (see trust-proxy note) |
| `src/auth/passwords.ts` | scrypt (N=2^15, r=8, p=1) with per-user salts + timing-equalizing burn |
| `src/auth/session.ts` | signed session cookie, rotation at login, CSRF token layer (`--auth session`) |
| `src/auth/jwt.ts` | HS256 verifier pinned by construction; declared `alg` never honored (`--auth jwt`) |
| `test/security.test.ts` | executable proof of every claim above, run against the live server |
| `.github/workflows/ci.yml` | build+test matrix, `npm audit --audit-level=high`, secret scan |
| `.env.example` | placeholder names only — never a format-exact secret |
| `.securekit.json` | generation marker (tool/template version, options) for `doctor` |
| `Dockerfile` | multi-stage, non-root, healthcheck (`--include docker`) |
| `scripts/security-selfcheck.mjs` | zero-dep SARIF self-check (`--include sarif`) |

## Security decisions baked into the templates

- **Cookies/session vs JWT (`--auth`).** `session` (default): server-side
  sessions in a signed cookie — revocable on logout, CSRF needs a token layer
  (included), but requires sticky storage at multi-instance scale. `jwt`:
  stateless HS256 access tokens, 15-min TTL, algorithm pinned *by
  construction* (no library option to forget) — but bearer tokens live in JS
  reach if your XSS story is weak, and cannot be revoked before expiry. Pick
  per your threat model; a SPA + first-party API usually fits `session`
  better.
- **Rate limiting is per-process and coupled to `trust proxy`.** The limiter
  buckets by `req.ip`; `req.ip` is only truthful when `TRUST_PROXY_HOPS`
  matches your real hop count. Behind a proxy/LB with `TRUST_PROXY_HOPS=0`
  every client shares one bucket; with `true` anyone can forge
  `X-Forwarded-For` and pick their own. Set the number. For multi-instance
  deployments this in-memory limiter is a starter, not the answer — enforce
  at the edge or with a shared store.
- **Body limits matter because parsing is DoS surface.** `express.json()`
  without a limit lets a 1 GB request buy attacker-controlled heap; the
  template caps JSON at 64 kb and urlencoded at 32 kb, sized *before* routes
  run. Change the numbers to your largest legitimate payload — do not remove
  them.

## Verifying a generated project

Do not take the README's word for it:

```sh
cd <generated-project>
cp .env.example .env        # fill real values from your secret manager
npm install
npm run build && npm test   # the emitted security.test.ts must pass
node /path/to/securekit/dist/cli.js audit .      # 0 findings or investigate
node /path/to/securekit/dist/cli.js doctor .     # marker, pin drift, staleness
```

CI does this continuously: the `template-verify` job generates, installs,
builds, tests, audits and doctors a real project on Node 20 and 22 for each
auth mode — a scaffolder's CI must verify its **output**, not just its source.

## How this compares to the usual starting points

| Path | Defaults are… |
| --- | --- |
| `express-generator` | a working Express app: no helmet, no body-limit discipline, error handling that can leak stack traces in dev mode, no security tests |
| `fastify-cli` | a solid framework with *some* good instincts (fastify itself is stricter than express), but the generated project still has no auth pattern, no validation-at-the-boundary discipline, no security CI steps |
| `npm init` + hand-wiring | whatever you remembered to add at 2 a.m. — this is the default failure mode the tool exists to interrupt |

None of those defaults are hardened; that is simply what starter generators do
— they optimize for a hello-world that compiles. securekit's difference is one
set of pre-wired choices and a rule set to check them, not a qualitative claim
about being "more secure than X": a well-run team hardening an
express-generator app beats a careless team running securekit output every
time. (securekit's audits are heuristic line scans, not an AST or a taint
analysis — expect misses on both sides.)

## Development

```sh
npm ci
npm run typecheck   # tsc --noEmit
npm test            # builds, then scripts/run-tests.mjs (explicit file list;
                    # node --test does not expand globs before v21 — keep it that way)
npm run docs:rules  # renders docs/RULES.md from src/rules.ts
```

Tests are fully offline, use `os.tmpdir()` with cleanup, and `node:test`.
See CONTRIBUTING.md before touching templates or `compat.json`.

## Roadmap

Not implemented, not claimed:

- `--framework fastify` and `--framework hono` (`compat.json` lists them as
  `roadmap` with no pins)
- database wiring (the internal `db` option is fixed to `none`; no CLI flag exists)
- npm publishing and a `create securekit` zero-install path
- AST-based analysis to replace the heuristic line scan

## License

MIT — see [LICENSE](LICENSE).
