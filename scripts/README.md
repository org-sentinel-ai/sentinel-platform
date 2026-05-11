# scripts/

Bootstrap + install scripts for Sentinel.  Every script in this
directory:

- Runs with `set -euo pipefail`.
- Fails fast with a clear error when a dependency is missing.
- Is idempotent: re-running is safe.

| Script               | Purpose                                                |
| -------------------- | ------------------------------------------------------ |
| `install.sh`         | One-shot Helm install onto whichever cluster `kubectl` |
|                      | is currently pointed at. Detects kind / minikube /     |
|                      | external clusters and polls for the first detection.   |
| `dev-bootstrap.sh`   | Create a `kind` cluster, build every Sentinel image,   |
|                      | load them into the cluster, install the Helm chart.    |
| `seed-demo.sh`       | Trigger the IMDS-SSRF reproduction against the dev     |
|                      | stack and print the dashboard URL for the alert.       |
| `kind-bootstrap.sh`  | Pre-existing helper that just creates the kind cluster.|

## install.sh

```bash
# Real install:
./scripts/install.sh

# Inspect what would happen without making any cluster changes:
./scripts/install.sh --dry-run
```

Flags:

| Flag              | Default              | Purpose                          |
| ----------------- | -------------------- | -------------------------------- |
| `--dry-run`       | _disabled_           | Print actions, do nothing        |
| `--ns NS`         | `sentinel`           | Target namespace                 |
| `--release NAME`  | `sentinel`           | Helm release name                |
| `--tag TAG`       | `latest`             | Image tag override               |
