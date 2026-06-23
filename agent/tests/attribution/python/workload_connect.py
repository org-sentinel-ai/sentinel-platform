"""Synthetic Python attribution workload: outbound TCP connect.

This workload makes ONE known syscall — a `connect(2)` (surfaced by the
agent as the `tcp_connect` kprobe event) — from inside the installed
`requests` package.  The agent's CPython uprobe walks the PyFrameObject
chain, reads `co_filename`, and `python::path_to_package()` walks the
path up to the `site-packages/requests/` segment to attribute the
syscall to the `requests` ecosystem package.

The destination is RFC 5737 TEST-NET-1 (192.0.2.x) so the workload is
safe to distribute and never reaches a real host; the connect attempt
itself is enough to fire the kprobe.

Ground truth lives in workload_connect.truth.yaml.  The expected
`source_file` / `line` is the call site INSIDE requests where the socket
connect originates, NOT this file — that is the whole point of
attribution: the syscall is blamed on the package, not the app.
"""

import requests

# A 1ms-timeout GET to TEST-NET-1.  requests opens a urllib3 connection
# pool and issues connect() from within its own package tree.
try:
    requests.get("http://192.0.2.10/", timeout=0.001)
except Exception:
    # We only care that the connect() syscall was emitted and attributed;
    # the connection failing (unreachable TEST-NET) is expected.
    pass
