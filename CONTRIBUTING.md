# Contributing to securekit

## Ground rules

- No git identity exists on the maintainer machine used for verification —
  commits land through the repository owner's tooling, not from scripted
  `git` runs in CI jobs here.
- **Never commit a credential-shaped literal**, anywhere — including tests,
  templates and `.env.example`. GitHub Push Protection rejects such pushes,
  and a scaffolder is exactly where people are tempted to paste real values.
  Use `REPLACE_ME_NOT_A_REAL_TOKEN`-style placeholders.
  `tests/no-secrets.test.js` enforces this for every tracked file and for
  every generated project; assemble any token *format* you need for a test
  from fragments at runtime (see `secretguard/scripts/fixture-values.mjs`
  for the pattern).
- Generated code must not make network calls at import time and must not
  phone home. The test-suite is fully offline.

## Adding or changing an audit rule

1. Add a `RuleMeta` entry to `src/rules.ts` (single source of truth — the
   CLI `rules` command, SARIF driver entries and `docs/RULES.md` all render
   from it; never duplicate rule text).
2. Implement the check in `src/audit/engine.ts` and register it in `CHECKS`.
   Anchors should be tight: line-scan heuristics with a stated confidence.
3. Add a triggering snippet to `examples/bad-project` — CI runs
   **per-rule coverage** (`tests/audit.test.js`): a rule that can never fire
   on the fixture fails the build. Rules that can never fire are dead weight.
4. Prove no false positive on the tool's own output: `npm test` audits every
   generated project (session/jwt/none) and requires zero findings.

## Adding or changing a template

Templates are TypeScript string modules under `src/templates/` — a broken
template body is caught by `tsc`, and the emitted text is asserted
byte-oriented in `tests/create.test.js`.

- Keep the middleware order in `appTs()` intact (headers → CORS → body caps →
  logging → rate limit → routes → errors); the security tests depend on it.
- Absence assertions in tests strip comments before matching (`codeOnly`),
  because templates document rejected patterns in prose. Keep rationale in
  comments, not in code.
- Anything you add must survive three gates, all in CI: the generated
  project's own `npm test`, `securekit audit` (0 findings) and
  `securekit doctor`.

## Refreshing `templates/compat.json` — deliberately, never implicitly

`compat.json` records when the templates were last verified end-to-end and
the exact dependency pins they were verified against. The staleness warning
is a *mitigation, not a fix*: it says nobody has proven the templates still
work; only verification proves they do.

Refresh only by doing this, in one honest commit:

1. Bump the pins in `templates/compat.json` to the versions you intend to
   verify (exact versions, no ranges).
2. Run the template-verify flow locally:
   `node dist/cli.js create probe --dir "$TMP/probe"`, then inside it
   `npm install && npm run build && npm test`.
3. Run `node dist/cli.js doctor "$TMP/probe"` and `audit` — both must be clean.
4. Only then set `lastVerified` to the date that actually passed steps 2–3,
   for the Node versions you actually ran.

Do not edit `lastVerified` to silence a warning; do not update pins without
re-running steps 2–3. Tests inject `now` into `computeStaleness`
(`src/compat.ts`), so the warning behavior is tested without depending on
the real clock — that also means changing `lastVerified` never breaks the
test-suite, and a stale manifest is exactly what CI flags.

## Version string

`src/version.ts` is the source of truth; keep it in sync with
`package.json` in the same commit (release checklist item).
