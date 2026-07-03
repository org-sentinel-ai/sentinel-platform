"""Synthetic Python attribution workload: file write (openat-for-write).

This workload makes ONE known syscall — an `openat(2)` with O_WRONLY —
from inside the installed `yaml` (PyYAML) package: PyYAML opens a file
for writing while dumping a document.  The agent attributes the syscall
to the `yaml` package via the site-packages path walk.

The file is written under the workload's own temp dir so the workload is
hermetic and leaves nothing behind once the runner cleans up.

Ground truth lives in workload_openat.truth.yaml.
"""

import os
import tempfile
import time

import yaml

# NOTE (fixture caveat): the openat() below is issued by the workload's own
# `open(path, "w")`, NOT from inside PyYAML (PyYAML's dump takes an already-open
# stream and never opens files). So this currently attributes to the workload
# file, not `yaml`. Reaching the yaml/__init__.py truth needs a package whose
# API actually opens the file internally — tracked as a fixture redesign.
#
# Looped for ~16s so the uprobe-discovery loop attaches to this interpreter and
# the process stays alive for the /proc/<pid>/mem frame resolver.
for _ in range(16):
    fd, path = tempfile.mkstemp(suffix=".yaml")
    os.close(fd)
    try:
        with open(path, "w") as f:
            yaml.safe_dump({"sentinel": "attrbench"}, f)
    finally:
        os.unlink(path)
    time.sleep(1)
