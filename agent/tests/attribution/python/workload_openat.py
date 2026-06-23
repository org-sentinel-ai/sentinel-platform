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

import yaml

fd, path = tempfile.mkstemp(suffix=".yaml")
os.close(fd)
try:
    # yaml.safe_dump opens `path` for writing from inside the PyYAML
    # package, so the resulting openat() is attributed to `yaml`.
    with open(path, "w") as f:
        yaml.safe_dump({"sentinel": "attrbench"}, f)
finally:
    os.unlink(path)
