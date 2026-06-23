// Synthetic Node.js attribution workload: scoped-package connect.
//
// This workload exercises the SCOPED-package path of the attribution
// resolver: `nodejs::extract_node_modules_package()` must keep the
// `@scope/name` token whole rather than collapsing on the first slash.
//
// `@redis/client` opens a TCP connection to a Redis endpoint on
// TEST-NET-1 (RFC 5737); the connect() is attributed to the scoped
// package `@redis/client`.
//
// Run with `node --perf-basic-prof workload_scoped.js`.
const { createClient } = require("@redis/client");

const client = createClient({
  socket: { host: "192.0.2.20", port: 6379, connectTimeout: 1, reconnectStrategy: false },
});

client.on("error", () => {
  // Unreachable TEST-NET endpoint; the connect() syscall has already
  // been attributed to @redis/client.
});

client.connect().catch(() => {});
