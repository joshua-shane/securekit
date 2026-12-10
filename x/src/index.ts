import { createApp } from "./app.js";
import { config } from "./config.js";
import { setReady } from "./routes.js";
import { log } from "./log.js";

const app = createApp();
const server = app.listen(config.port, config.host, () => {
  setReady(true);
  log("info", "listening", { port: config.port, host: config.host });
});

// Socket-level timeouts cap slow-client (slowloris-style) exposure. Numbers
// assume a typical cloud LB idle timeout around 60s; tune to your edge.
server.requestTimeout = 15_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 65_000;

// Graceful shutdown: flip readiness to 503 FIRST so the load balancer stops
// routing, drain in-flight requests, force-close after a bounded deadline.
function shutdown(signal: string): void {
  setReady(false);
  log("info", "shutdown_begin", { signal });
  const force = setTimeout(() => {
    log("error", "shutdown_forced");
    server.closeAllConnections();
    process.exit(1);
  }, 10_000);
  force.unref();
  server.close(() => {
    log("info", "shutdown_complete");
    process.exit(0);
  });
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
