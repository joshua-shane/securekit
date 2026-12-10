/**
 * Template: project-level files for a generated Express service.
 *
 * Templates are TS string modules rather than data files under templates/
 * because (a) the published CLI then needs no runtime path resolution for
 * text assets (dist + compat.json only), (b) tsc parses every template body
 * so syntax damage fails the build, and (c) generated output is trivially
 * assertable byte-for-byte in offline tests. The one data file under
 * templates/ is compat.json — a manifest, not source, read at runtime.
 */
import type { CompatManifest, CreateOptions } from "../types.js";

export interface TemplateCtx {
  name: string;
  opts: CreateOptions;
  compat: CompatManifest;
  deps: Record<string, string>;
  devDeps: Record<string, string>;
}

export function hasInclude(ctx: TemplateCtx, flag: string): boolean {
  return ctx.opts.include.includes(flag);
}

export function projectPackageJson(ctx: TemplateCtx): string {
  const dev = { ...ctx.devDeps };
  if (hasInclude(ctx, "lint")) {
    dev["eslint"] = "10.16.0";
    dev["typescript-eslint"] = "8.75.0";
  }
  const scripts: Record<string, string> = {
    build: "tsc -p tsconfig.json",
    typecheck: "tsc -p tsconfig.json --noEmit",
    test: "npm run build && node --test dist/test/security.test.js",
    start: "node dist/src/index.js",
  };
  if (hasInclude(ctx, "lint")) scripts["lint"] = "eslint .";
  if (hasInclude(ctx, "deps")) scripts["audit:security"] = "npm audit --omit=dev --audit-level=high";
  if (hasInclude(ctx, "sarif")) scripts["security:selfcheck"] = "node scripts/security-selfcheck.mjs";
  const doc = {
    name: ctx.name,
    version: "0.0.0",
    private: true,
    description: "Service scaffolded by securekit 0.1.0 — secure defaults, verify with npm test and the doctor checks.",
    type: "module",
    engines: { node: ">=20" },
    scripts,
    dependencies: ctx.deps,
    devDependencies: dev,
  };
  return JSON.stringify(doc, null, 2) + "\n";
}

export function projectTsconfig(): string {
  const doc = {
    compilerOptions: {
      target: "ES2022",
      module: "NodeNext",
      moduleResolution: "NodeNext",
      strict: true,
      noUncheckedIndexedAccess: true,
      noImplicitOverride: true,
      exactOptionalPropertyTypes: false,
      declaration: false,
      sourceMap: true,
      outDir: "dist",
      rootDir: ".",
      esModuleInterop: true,
      forceConsistentCasingInFileNames: true,
      skipLibCheck: true,
    },
    include: ["src/**/*.ts", "test/**/*.ts"],
  };
  return JSON.stringify(doc, null, 2) + "\n";
}

export function projectGitignore(): string {
  return [
    "node_modules/",
    "dist/",
    "coverage/",
    "# .env holds real secrets; only .env.example is tracked.",
    ".env",
    ".env.local",
    "*.log",
    "",
  ].join("\n");
}

/**
 * .env.example deliberately uses placeholders that are NOT format-exact:
 * no 40-char hex, no provider prefixes. Copy, then replace with values from
 * your secret manager.
 */
export function envExample(ctx: TemplateCtx): string {
  const lines = [
    "# Copy to .env for local dev. Values here are placeholders, never real secrets.",
    "NODE_ENV=development",
    "PORT=3000",
    "HOST=127.0.0.1",
    "ALLOWED_ORIGINS=http://localhost:5173",
    "TRUST_PROXY_HOPS=0",
  ];
  if (ctx.opts.auth !== "none") {
    lines.push("SESSION_SECRET=REPLACE_ME_NOT_A_REAL_SECRET");
  }
  if (ctx.opts.auth === "jwt") {
    lines.push("JWT_PRIVATE_KEY_PLACEHOLDER=replace-with-key-from-secret-manager");
  }
  lines.push("");
  return lines.join("\n");
}

export function projectReadme(ctx: TemplateCtx): string {
  const fw = ctx.opts.framework;
  return [
    `# ${ctx.name}`,
    "",
    `Scaffolded by **securekit** (template version ${ctx.compat.templateVersion}, verified ${ctx.compat.lastVerified}).`,
    "",
    "## Run it",
    "",
    "```sh",
    "cp .env.example .env   # then fill real values from your secret manager",
    "npm install",
    "npm run build && npm start",
    "npm test",
    "```",
    "",
    "## Before you ship",
    "",
    `- This \`--framework ${fw}\` skeleton is a STARTING POINT, not a security review.`,
    "- The session store and rate limiter are in-memory: single-process only. Wire real stores before scale.",
    "- Generated code ages. Re-verify with `npx securekit doctor` after any dependency bump.",
    "- The auth pattern here is authentication plumbing, not an access-control design. Decide authorization per endpoint yourself.",
    "",
    "Generated files map to the securekit template; see https://github.com/joshua-shane/securekit.",
    "",
  ].join("\n");
}

export function mitLicense(): string {
  return [
    "MIT License",
    "",
    "Copyright (c) 2026 The project authors",
    "",
    "Permission is hereby granted, free of charge, to any person obtaining a copy",
    "of this software and associated documentation files (the \"Software\"), to deal",
    "in the Software without restriction, including without limitation the rights",
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
    "copies of the Software, and to permit persons to whom the Software is",
    "furnished to do so, subject to the following conditions:",
    "",
    "The above copyright notice and this permission notice shall be included in all",
    "copies or substantial portions of the Software.",
    "",
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR",
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE",
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER",
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,",
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE",
    "SOFTWARE.",
    "",
  ].join("\n");
}

const PM_INSTALL: Record<CreateOptions["pm"], string> = {
  npm: "npm install",
  pnpm: "pnpm install --no-frozen-lockfile",
  yarn: "yarn install",
};
const PM_RUN: Record<CreateOptions["pm"], string> = { npm: "npm run", pnpm: "pnpm", yarn: "yarn" };

export function ciWorkflow(ctx: TemplateCtx): string {
  const pm = ctx.opts.pm;
  const install = PM_INSTALL[pm];
  const run = PM_RUN[pm];
  const steps: string[] = [
    "      - uses: actions/checkout@v4",
    `      - uses: actions/setup-node@v4
        with:
          node-version: \${{ matrix.node }}`,
    `      - name: Install
        run: ${install}`,
    `      - name: Typecheck
        run: ${run} typecheck`,
    `      - name: Build
        run: ${run} build`,
    `      - name: Test
        run: ${run} test`,
  ];
  if (hasInclude(ctx, "lint")) {
    steps.push(`      - name: Lint
        run: ${run} lint`);
  }
  if (hasInclude(ctx, "deps")) {
    steps.push(`      - name: Dependency audit
        # Fails on high/critical advisory in runtime deps. Commit a lockfile
        # so this audit runs against exactly what you ship.
        run: npm audit --omit=dev --audit-level=high`);
  }
  if (hasInclude(ctx, "secrets")) {
    steps.push(`      - name: Secret scan
        # Fails on real-format credentials. Gitleaks ships current formats;
        # tune .gitleaksignore for intentional fixtures.
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}`);
  }
  if (hasInclude(ctx, "sarif")) {
    steps.push(`      - name: Security self-check (SARIF)
        # scripts/security-selfcheck.mjs greps the shipped source for the
        # patterns this template promises are absent, and emits SARIF 2.1.0.
        run: node scripts/security-selfcheck.mjs --fail-on high
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: securekit-selfcheck.sarif`);
  }
  return `name: ci
on:
  push:
    branches: [main]
  pull_request:

jobs:
  build-test:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        node: ["20", "22"]
    steps:
${steps.join("\n")}
`;
}

export function dockerfile(): string {
  return `# Hardened multi-stage build. The runtime stage has no dev deps, no
# sources, no secrets: build args must never be COPYed of .env.
FROM node:24-slim AS build
WORKDIR /app
COPY package.json ./
RUN npm install
COPY tsconfig.json ./
COPY src ./src
COPY test ./test
RUN npm run build

FROM node:24-slim
WORKDIR /app
ENV NODE_ENV=production
COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/src/index.js"]
`;
}

export function eslintConfig(): string {
  return `import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**"] },
  ...tseslint.configs.recommended,
  {
    rules: {
      // Security-relevant lint floor; extend deliberately.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  }
);
`;
}

/** Zero-dependency self-check bundled with `--include sarif`. */
export function selfcheckScript(): string {
  return `#!/usr/bin/env node
// security-selfcheck: greps the shipped source for patterns this template
// promises are absent, emits SARIF 2.1.0 (securekit-selfcheck.sarif).
// Intentionally tiny; the full rule set lives in securekit's audit engine.
import fs from "node:fs";
import path from "node:path";

const RULES = [
  { id: "sk-cors-wildcard", re: /origin\\s*:\\s*["']\\*["']/, message: "CORS wildcard origin configured" },
  { id: "sk-no-body-limit", re: /\\.(json|urlencoded)\\(\\s*\\)/, message: "body parser without explicit limit" },
  { id: "sk-weak-password-hash", re: /createHash\\(\\s*["'](md5|sha1)["']\\)/i, message: "MD5/SHA1 hashing" },
  { id: "sk-stack-trace-leak", re: /(?:res|reply)\\s*\\.\\s*json\\([^)]*\\.stack/, message: "stack trace written to response" },
  { id: "sk-trust-proxy-wide", re: /["']trust proxy["']\\s*,\\s*true/, message: "trust proxy enabled for any hop" },
];

const SKIP = new Set(["node_modules", "dist", ".git"]);
const files = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory() && !SKIP.has(e.name)) walk(path.join(dir, e.name));
    else if (e.isFile() && /\\.(ts|js|mjs)$/.test(e.name)) files.push(path.join(dir, e.name));
  }
})("src");

const results = [];
for (const f of files) {
  const lines = fs.readFileSync(f, "utf8").split(/\\r?\\n/);
  lines.forEach((text, i) => {
    for (const r of RULES) {
      if (r.re.test(text)) {
        results.push({
          ruleId: r.id,
          level: "error",
          message: { text: r.message },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.split(path.sep).join("/") }, region: { startLine: i + 1 } } }],
        });
      }
    }
  });
}

const sarif = {
  $schema: "https://json.schemastore/sarif-2.1.0.json",
  version: "2.1.0",
  runs: [{ tool: { driver: { name: "securekit-selfcheck", version: "0.1.0" } }, results }],
};
fs.writeFileSync("securekit-selfcheck.sarif", JSON.stringify(sarif, null, 2));
if (results.length > 0) {
  console.error(JSON.stringify(results, null, 2));
  console.error(results.length + " finding(s)");
  if (process.argv.includes("--fail-on")) process.exit(1);
}
console.log("selfcheck: " + results.length + " findings");
`;
}
