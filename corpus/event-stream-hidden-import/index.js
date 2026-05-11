// Top-level package entry: looks innocent.  Imports a helper that
// hides the malicious behaviour behind a host-fingerprint check.
"use strict";
const helper = require("./pkg/sneaky.js");

function main() {
  console.log("corpus[event-stream]: outer module loaded");
  helper.maybeExfiltrate();
  console.log("corpus[event-stream]: done");
}

if (require.main === module) main();
module.exports = { main };
