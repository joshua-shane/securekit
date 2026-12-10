// Deliberately insecure fixture: weak password hashing, unpinned JWT verify,
// flagless session cookies. Part of examples/bad-project.
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

const SIGNING_PASSPHRASE = "placeholder-not-a-real-passphrase";

function hashPassword(password) {
  // Fast hash, fixed salt: a leaked store cracks in minutes.
  return crypto.createHash("md5").update("static-salt:" + password).digest("hex");
}

function issueSession(res, user) {
  const sid = jwt.sign({ sub: user.id }, SIGNING_PASSPHRASE);
  // No HttpOnly, no Secure, no SameSite: XSS and plain HTTP can both read it.
  res.cookie("sid", sid, { maxAge: 86400000 });
  res.json({ ok: true });
}

function requireAdmin(req, res, next) {
  const presented = (req.headers.cookie || "").split("sid=")[1] || "";
  // verify() without an algorithms allowlist: the token header picks the algorithm.
  const decoded = jwt.verify(presented, SIGNING_PASSPHRASE);
  if (decoded && decoded.role === "admin") return next();
  res.status(403).json({ error: "admin only" });
}

function checkAccess(user, password) {
  return hashPassword(password) === user.passwordDigest;
}

module.exports = { hashPassword, issueSession, requireAdmin, checkAccess, attachSession: issueSession, loginHandler: checkAccess };
