"""Synthetic Python attribution workload: file write (openat-for-write).

This workload makes a known `openat(2)` with write intent from INSIDE the
installed `joblib` package: `joblib.dump()` opens the destination file for
writing itself (`open(filename, "wb")` in `joblib/numpy_pickle.py`), so the
innermost Python frame at the openat syscall is joblib's, not the workload's.
The agent attributes the syscall to the `joblib` package via the
site-packages path walk.

(The previous PyYAML fixture could not be attributed: `yaml.dump` takes an
already-open stream and never opens files, so the openat came from the
workload's own `open()`. joblib opens internally, which is the whole point.)

The file is written under the workload's own temp dir so the workload is
hermetic and leaves nothing behind once the runner cleans up.

Looped for ~16s so the uprobe-discovery loop attaches to this interpreter and
the process stays alive for the /proc/<pid>/mem frame resolver.

Ground truth lives in workload_openat.truth.yaml.
"""

import os
import tempfile
import time

import joblib

for _ in range(16):
    fd, path = tempfile.mkstemp(suffix=".jbl")
    os.close(fd)
    try:
        # joblib.dump opens `path` for writing from inside joblib itself;
        # the openat(2) is issued from joblib/numpy_pickle.py, not this file.
        joblib.dump({"sentinel": "attrbench"}, path)
    finally:
        os.unlink(path)
    time.sleep(1)
