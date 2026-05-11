# xz-style staged backdoor — corpus reproduction

## Threat model

The published tarball contains a payload that is **not present in the
source git tag**. The structural hash of the on-disk tree differs
from the structural hash computed by hashing every file referenced by
the git tag. This is the core "xz utils 5.6.0" attack pattern from
March 2024.

This reproduction:

- `src/` is the "git tag" view of the package (one harmless file).
- `dist/` is the "published tarball" view (same harmless file plus an
  extra `dist/post_install_payload.sh` that the source tree never
  declared).
- `compute_hashes.py` emits both hashes side-by-side so a human can
  observe the drift; Sentinel's AST engine would detect this when it
  diffs the registry tarball against the upstream git tag.

## Which Sentinel detector fires?

- AST engine performs **structural hash divergence**: tree-hash of
  `dist/` differs from tree-hash of `src/`.
- This is a static signal (no runtime trigger), so Tier-1 / agent
  flags the package on install rather than on call.
- Forensics emits a post-mortem citing the divergence.

## Run

```bash
make trigger-xz-staged
```

## Safe-to-distribute notes

The "payload" is a shell script that only echoes a string. There is
no compiled artifact, no network, no eval.
