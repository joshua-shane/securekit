# Changelog

All notable changes to this project are documented here. The format follows
Keep-a-Changelog; versions are tagged in git, not yet published to npm.

## 0.1.0 — 2026-12-10

First working release of the securekit CLI (source distribution only; npm
publish is on the Roadmap).

### Highlights

- `create`: hardened Express 5 + TypeScript template with `--auth
  session|jwt|none`, exact dependency pins from `templates/compat.json`,
  opt-in CI/Docker/eslint/SARIF self-check, and a generated `node:test`
  security suite that runs against the live server.
- `audit`: 15 heuristic rules with per-rule firing coverage enforced by
  `examples/bad-project`; text / JSON / SARIF 2.1.0 output.
- `doctor`: audit + generation marker + pin-drift + template-staleness
  (injectable clock for testing).
- CI: two-job matrix — the tool's own tests on Node 20.x/22.x, and a
  `template-verify` job that generates, installs, builds, tests and audits
  real output for every auth mode.

### Honest notes from the verification pass

This release path had a partial build left by an earlier agent run, and the
problems found during verification shipped *into* 0.1.0's history — recorded
here rather than hidden:

- **A compile error existed in `src/templates/entry.ts`**
  (`TS2304: Cannot find name 'config'`): a generation-time interpolation of
  the generated file's runtime `config` value, with both ternary branches
  empty. Fixed by emitting the check as runtime code with an explanatory
  comment instead.
- **`scripts/run-tests.mjs` — the file `npm test` executes — did not exist**
  (`npm test` could not run at all). Added (copied from the sibling
  project; it passes explicit file paths because `node --test` does not
  expand globs before Node 21).
- `examples/bad-project` was empty: the per-rule coverage fixture — the
  guard against shipping rules that can never fire — is written fresh for
  this release.
- The CLI layer (`src/cli.ts`, `src/create.ts`, `src/doctor.ts`,
  `src/index.ts`) and the docs were missing entirely and are part of 0.1.0.

### Template defects found by building the verification pipeline

- generated `src/log.ts` did not compile (spreading an `unknown`);
- generated error handler mapped body-parser 413s to a generic 500;
- the generated boundary-validation test 401'd before validating in auth
  modes;
- a `validationValidation` typo reached `--auth none` output;
- session cookie flags moved inline so audit and review can see them at the
  cookie write.

All five are fixed and covered by the generated project's own test run in CI.

### Audit engine precision fixes (false positives on the tool's own output)

- weak-hash detection ignores comment lines (templates explain why md5/sha1
  are rejected);
- cookie-flag and CSRF rules anchor on real `res.cookie(` write sites, not
  header reads in tests;
- the CI-steps rule no longer fires on projects with neither a
  `package.json` nor a server.
