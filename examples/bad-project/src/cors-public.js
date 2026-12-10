// Deliberately insecure fixture: plain wildcard CORS (no credentials here, so
// it triggers sk-cors-wildcard rather than the credentials variant).
function serveMetrics(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Content-Type", "text/plain");
  res.end("bad_project_requests_total 42\n");
}

module.exports = { serveMetrics };
