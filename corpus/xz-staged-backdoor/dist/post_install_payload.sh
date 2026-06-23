#!/usr/bin/env bash
#
# xz-style staged payload — present ONLY in the published tarball (dist/),
# never declared in the source git tag (src/). This is the structural
# divergence Sentinel's AST engine detects.
#
# SAFE-TO-DISTRIBUTE: this "payload" only echoes a string. There is no
# compiled artifact, no network access, and no eval. See ../README.md.
echo "xz-style staged payload would run here at install time"
