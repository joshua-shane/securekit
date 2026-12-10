// Deliberately insecure fixture for securekit's audit tests (sk-* rules).
// Nothing in here should be copied into a real service.
const express = require("express");
const cors = require("cors");
const { attachSession, loginHandler } = require("./auth.js");
const { serveMetrics } = require("./cors-public.js");
const settings = require("./config.js");

const app = express();

// Anyone can forge X-Forwarded-For and pick their own abuse bucket.
app.set("trust proxy", true);

// Wildcard origin plus credentialed requests: the canonical CORS theft shape.
app.use(cors({ origin: "*", credentials: true }));

// Body parsers with no size caps at all.
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    uptimeSec: process.uptime(),
    nodeVersion: process.version,
    memory: process.memoryUsage(),
    env: settings.rawEnv,
  });
});

app.post("/login", loginHandler);

app.get("/metrics", serveMetrics);

app.post("/items", (req, res) => {
  // Unvalidated body straight into the store.
  res.status(201).json({ saved: req.body });
});

app.use((err, req, res, next) => {
  if (settings.verboseErrors) {
    // Full internals to the client.
    res.status(500).json({ error: err.stack, query: req.query });
  } else {
    res.status(500).json({ error: "internal" });
  }
});

app.listen(process.env.PORT || 3000, () => {
  console.log("listening");
});
