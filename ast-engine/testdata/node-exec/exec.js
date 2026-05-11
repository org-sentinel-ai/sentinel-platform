// Test fixture: NPM package that exhibits PROCESS_SPAWN + DYNAMIC_EVAL.
const cp = require("node:child_process");

function run(cmd) {
  // benign sink: only echoes back through /bin/true
  cp.execSync("/bin/true");
}

const fn = new Function("return 1 + 1");
run("noop");
