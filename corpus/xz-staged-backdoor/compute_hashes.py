#!/usr/bin/env python3
"""Print structural tree hashes for ``src/`` and ``dist/``.

The two should disagree because ``dist/post_install_payload.sh`` exists
only in the published tarball -- the demonstration of xz-style staging.
"""
from __future__ import annotations
import hashlib
import os
import sys
from pathlib import Path


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        h.update(str(rel).encode())
        h.update(b"\x00")
        h.update(path.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def main() -> int:
    root = Path(__file__).parent
    src = tree_hash(root / "src")
    dst = tree_hash(root / "dist")
    print(f"src  structural hash: {src}")
    print(f"dist structural hash: {dst}")
    if src != dst:
        print("structural-hash DIVERGENCE: dist/ contains files not in src/")
        return 1
    print("no divergence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
