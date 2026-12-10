import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

// Why scrypt here and what was rejected:
//  - md5/sha1: no salt, no work factor; GPU-cracked in seconds. Never.
//  - bcrypt: 72-byte silent input truncation (passphrases lose their tail)
//    and weaker memory-hardness than modern KDFs.
//  - argon2id: OWASP's first pick, but needs a native dependency.
// scrypt ships with node:crypto, so the store is zero-dependency. Parameters
// follow the OWASP Password Storage Cheat Sheet floor: N=2^15, r=8, p=1 with
// a 16-byte random salt per password.
const N = 32768;
const R = 8;
const P = 1;
const KEY_LEN = 64;
const MAXMEM = 128 * 1024 * 1024;

// NFKC folding before hashing: visually-identical unicode variants of the
// same password should verify the same way (OWASP guidance).
function normalize(password: string): string {
  return password.normalize("NFKC");
}

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(normalize(password), salt, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
  return ["scrypt", String(N), String(R), String(P), salt.toString("hex"), hash.toString("hex")].join("$");
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const params = { N: Number(parts[1]), r: Number(parts[2]), p: Number(parts[3]), maxmem: MAXMEM };
  const salt = Buffer.from(parts[4] ?? "", "hex");
  const expected = Buffer.from(parts[5] ?? "", "hex");
  if (!Number.isFinite(params.N) || salt.length === 0 || expected.length === 0) return false;
  const actual = scryptSync(normalize(password), salt, expected.length, params);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Constant-work on unknown users: run one verification against a burn hash
// so response time does not leak account existence.
const BURN_SALT = randomBytes(16);
const BURN_HASH = scryptSync("not-a-real-password", BURN_SALT, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
export function burnPasswordWork(): void {
  scryptSync("not-a-real-password", BURN_SALT, KEY_LEN, { N, r: R, p: P, maxmem: MAXMEM });
}

export function passwordPolicyIssues(password: string): string[] {
  const issues: string[] = [];
  if (password.length < 12) issues.push("too_short");
  if (password.length > 256) issues.push("too_long");
  if (/^(.)\1+$/.test(password)) issues.push("repeated_char");
  return issues;
}
void BURN_HASH; // referenced to keep the burn material alive
