"""Trigger script: a single ``import`` is enough to fire the detector."""
import evil_pkg  # noqa: F401  -- side effect is the demo
print("corpus[reverse-shell]: trigger completed.")
