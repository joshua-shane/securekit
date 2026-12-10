#!/usr/bin/env node
/**
 * securekit CLI. Exit codes are part of the contract (CI depends on them):
 *   0  success / no findings (audit, doctor)
 *   1  findings present (audit, doctor)
 *   2  usage error, invalid option value, bad target path, or a FAILED
 *      generation — never a silent 0 on failure.
 */
import fs from "node:fs";
import path from "node:path";
import { auditProject } from "./audit/engine.js";
import { formatJson, formatTable, toSarif } from "./formatters.js";
import { AUDIT_RULES } from "./rules.js";
import { version } from "./version.js";
import { createProject, normalizeOptions, CreateError } from "./create.js";
import { runDoctor } from "./doctor.js";

const USAGE = `securekit ${version} — secure-defaults scaffolder and auditor

Usage:
  securekit create <name> [options]     generate a hardened Express service
  securekit audit [dir] [options]       audit an existing project (exit 1 on findings)
  securekit doctor [dir] [options]      audit + generation-marker + staleness checks
  securekit rules [--json]              list the audit rule registry

create options:
  --dir <path>        target directory (default: ./<name>)
  --framework <id>    only "express" is implemented (default: express)
  --auth <mode>       session | jwt | none            (default: session)
  --pm <id>           npm | pnpm | yarn               (default: npm)
  --license <id>      mit | none                      (default: mit)
  --include <list>    comma list: ci,deps,secrets,lint,docker,sarif
                      (default: ci,deps,secrets)
  --force             write into a non-empty directory

audit/doctor options:
  --format <id>       text | json | sarif             (default: text)
  --output <file>     write report to a file instead of stdout

Global:
  -h, --help          show this help
  -v, --version       print version
`;

interface Parsed {
  flags: Map<string, string>;
  positionals: string[];
}

/** Strict flag parser: unknown options and missing values are usage errors. */
function parseFlags(
  args: string[],
  allowed: Set<string>,
  bools: Set<string> = new Set()
): Parsed {
  const flags = new Map<string, string>();
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith("-")) {
      positionals.push(a);
      continue;
    }
    let key = a;
    let value: string | null = null;
    const eq = a.indexOf("=");
    if (eq >= 0) {
      key = a.slice(0, eq);
      value = a.slice(eq + 1);
    }
    const bare = key.replace(/^--?/, "");
    if (!allowed.has(bare)) throw new CreateError(`unknown option "${key}"`);
    if (bools.has(bare)) {
      // A boolean flag never consumes the following argument, so `--force
      // outdir` cannot silently swallow the positional.
      if (value !== null && value !== "" && value !== "true" && value !== "false") {
        throw new CreateError(`option "--${bare}" is a flag and takes no value`);
      }
      if (flags.has(bare)) throw new CreateError(`option "--${bare}" given more than once`);
      flags.set(bare, "true");
      continue;
    }
    if (value === null) {
      const next = args[i + 1];
      if (next === undefined || next.startsWith("-")) throw new CreateError(`option "${key}" requires a value`);
      value = next;
      i += 1;
    }
    if (flags.has(bare)) throw new CreateError(`option "--${bare}" given more than once`);
    flags.set(bare, value);
  }
  return { flags, positionals };
}

type ExitCode = 0 | 1 | 2;

function writeOut(file: string | undefined, text: string): void {
  if (file) fs.writeFileSync(path.resolve(file), text + "\n", "utf8");
  else process.stdout.write(text + "\n");
}

function cmdCreate(args: string[]): ExitCode {
  const { flags, positionals } = parseFlags(
    args,
    new Set(["dir", "framework", "auth", "pm", "license", "include", "force"]),
    new Set(["force"])
  );
  if (positionals.length !== 1) {
    process.stderr.write("error: create needs exactly one project name\n\n" + USAGE);
    return 2;
  }
  const opts = normalizeOptions({
    framework: flags.get("framework"),
    auth: flags.get("auth"),
    pm: flags.get("pm"),
    license: flags.get("license"),
    include: flags.get("include")?.split(","),
  });
  const name = positionals[0];
  const dir = flags.get("dir") ?? path.join(process.cwd(), name);
  const outcome = createProject(name, dir, opts, flags.has("force"));
  process.stdout.write(`created ${outcome.files.length} files in ${outcome.dir}\n`);
  for (const f of outcome.files) process.stdout.write(`  ${f}\n`);
  process.stdout.write(`auth mode: ${opts.auth}, pm: ${opts.pm}, includes: ${opts.include.join(",") || "(none)"}\n`);
  process.stdout.write(`next: cd ${path.relative(process.cwd(), outcome.dir) || "."} && cp .env.example .env && ${opts.pm} install && ${opts.pm} test\n`);
  return 0;
}

function pathToFileUrl(dir: string): string {
  const p = dir.split(path.sep).join("/");
  // Windows: "D:/x" -> "file:///D:/x"; POSIX: "/x" -> "file:///x".
  return `file:///${p.replace(/^\/+/, "")}`;
}

function cmdAudit(args: string[]): ExitCode {
  const { flags, positionals } = parseFlags(args, new Set(["format", "output"]));
  const format = flags.get("format") ?? "text";
  if (!["text", "json", "sarif"].includes(format)) {
    process.stderr.write(`error: unknown --format "${format}" (expected text | json | sarif)\n`);
    return 2;
  }
  if (positionals.length > 1) {
    process.stderr.write("error: audit takes at most one target directory\n");
    return 2;
  }
  const target = path.resolve(positionals[0] ?? ".");
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
    process.stderr.write(`error: not a directory: ${target}\n`);
    return 2;
  }
  const result = auditProject(target);
  const out = flags.get("output");
  if (format === "json") writeOut(out, formatJson(result));
  else if (format === "sarif") writeOut(out, JSON.stringify(toSarif(result.findings, pathToFileUrl(target)), null, 2));
  else writeOut(out, formatTable(result.findings, { color: Boolean(process.stdout.isTTY && !process.env.NO_COLOR), quiet: false }, result.filesScanned));
  for (const skipped of result.skippedRules) process.stderr.write(`note: rule ${skipped} could not be evaluated\n`);
  return result.findings.length > 0 ? 1 : 0;
}

function cmdDoctor(args: string[]): ExitCode {
  const { flags, positionals } = parseFlags(args, new Set(["format", "output"]));
  const format = flags.get("format") ?? "text";
  if (!["text", "json"].includes(format)) {
    process.stderr.write(`error: unknown --format "${format}" (expected text | json)\n`);
    return 2;
  }
  if (positionals.length > 1) {
    process.stderr.write("error: doctor takes at most one target directory\n");
    return 2;
  }
  const target = path.resolve(positionals[0] ?? ".");
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
    process.stderr.write(`error: not a directory: ${target}\n`);
    return 2;
  }
  const report = runDoctor(target);
  if (report.markerError) process.stderr.write(`warning: ${report.markerError}\n`);
  if (!report.marker) process.stderr.write("note: no .securekit.json marker — this project was not generated by securekit (audit still runs)\n");
  if (report.stalenessWarning) process.stderr.write(`warning: ${report.stalenessWarning}\n`);
  for (const d of report.pinDrift) process.stderr.write(`warning: dependency pin drift — ${d}\n`);
  if (format === "json") writeOut(flags.get("output"), formatJson(report.audit));
  else writeOut(flags.get("output"), formatTable(report.audit.findings, { color: Boolean(process.stdout.isTTY && !process.env.NO_COLOR), quiet: false }, report.audit.filesScanned));
  return report.audit.findings.length > 0 || report.pinDrift.length > 0 ? 1 : 0;
}

function cmdRules(args: string[]): ExitCode {
  const { flags } = parseFlags(args, new Set(["json"]), new Set(["json"]));
  if (flags.has("json")) {
    process.stdout.write(JSON.stringify(AUDIT_RULES, null, 2) + "\n");
    return 0;
  }
  for (const r of AUDIT_RULES) {
    process.stdout.write(`${r.id}  [${r.severity}/${r.confidence}]  ${r.title}\n`);
    process.stdout.write(`    ${r.remediation}\n`);
  }
  process.stdout.write(`\n${AUDIT_RULES.length} rules\n`);
  return 0;
}

export function main(argv: string[]): ExitCode {
  const [cmd, ...rest] = argv;
  try {
    switch (cmd) {
      case undefined:
      case "help":
      case "--help":
      case "-h":
        process.stdout.write(USAGE);
        return 0;
      case "--version":
      case "-v":
        process.stdout.write(version + "\n");
        return 0;
      case "create":
        return cmdCreate(rest);
      case "audit":
        return cmdAudit(rest);
      case "doctor":
        return cmdDoctor(rest);
      case "rules":
        return cmdRules(rest);
      default:
        process.stderr.write(`error: unknown command "${cmd}"\n\n${USAGE}`);
        return 2;
    }
  } catch (err) {
    if (err instanceof CreateError) {
      process.stderr.write(`error: ${err.message}\n`);
      return 2;
    }
    throw err;
  }
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entry.endsWith(path.join("dist", "cli.js")) || entry.endsWith(path.join("src", "cli.ts"))) {
  process.exitCode = main(process.argv.slice(2));
}
