/**
 * Project file walk used by audit and doctor. Deliberately dependency-free
 * and conservative: skips vendored/build dirs, only reads small-ish text
 * files, and never follows symlinks.
 */
import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set(["node_modules", "dist", "build", "coverage", ".git", ".securekit-cache"]);
const TEXT_EXT = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".yml", ".yaml",
  ".env", ".txt", ".example", ".toml", ".dockerfile", ".md",
]);
const SPECIAL_NAMES = new Set([".env", ".env.local", "Dockerfile"]);
const MAX_FILE = 512 * 1024;

export interface ScannedFile {
  /** Repo-relative path, forward slashes. */
  rel: string;
  content: string;
}

function isTextish(rel: string): boolean {
  const base = path.posix.basename(rel);
  if (SPECIAL_NAMES.has(base)) return true;
  const ext = path.extname(base).toLowerCase();
  return TEXT_EXT.has(ext) || base.startsWith(".env");
}

export function walkProject(root: string): ScannedFile[] {
  const out: ScannedFile[] = [];
  const walk = (abs: string, relBase: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const rel = relBase ? `${relBase}/${e.name}` : e.name;
      const absChild = path.join(abs, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(absChild, rel);
      } else if (e.isFile()) {
        if (!isTextish(rel)) continue;
        let stat: fs.Stats;
        try {
          stat = fs.statSync(absChild);
        } catch {
          continue;
        }
        if (stat.size > MAX_FILE) continue;
        let content: string;
        try {
          content = fs.readFileSync(absChild, "utf8");
        } catch {
          continue;
        }
        if (content.includes("\0")) continue; // binary
        out.push({ rel, content });
      }
    }
  };
  walk(root, "");
  return out;
}

/** Match a regex per line of a file, returning 1-based line numbers. */
export function lineMatches(
  file: ScannedFile,
  re: RegExp
): Array<{ line: number; text: string; match: RegExpExecArray }> {
  const results: Array<{ line: number; text: string; match: RegExpExecArray }> = [];
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    re.lastIndex = 0;
    const m = re.exec(lines[i]);
    if (m) results.push({ line: i + 1, text: lines[i].trim(), match: m });
  }
  return results;
}

export function snippetOf(text: string, max = 100): string {
  const s = text.replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}
