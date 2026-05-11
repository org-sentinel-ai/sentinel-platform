# Safe-Pin Bot

On a Sentinel alert, this service opens a GitHub pull request that
replaces the offending package version with the nearest known-safe
version in the consumer repo. It is a thin Express service that
authenticates as a GitHub App and uses Octokit's Git Database API to
create a branch, commit the manifest patch, and open a PR — no local
clone is required.

## Endpoints

| Method | Path             | Purpose                                      |
| ------ | ---------------- | -------------------------------------------- |
| POST   | `/v1/safe-pin`   | Open a PR pinning `offending_package` -> `safe_version` |
| GET    | `/v1/pr-status`  | Return PR state for a given `alert_id`       |
| POST   | `/webhook`       | GitHub App webhook receiver (ack-only)       |
| GET    | `/health`        | Liveness probe                               |

### POST /v1/safe-pin

```json
{
  "repo": "octocat/hello-world",
  "ecosystem": "npm",
  "offending_package": "left-pad",
  "offending_version": "9.9.9",
  "safe_version": "1.3.0",
  "alert_id": "alert-123",
  "alert_summary": "Outbound connection to 192.0.2.10:80",
  "capability_drift": ["NETWORK_EGRESS", "PROCESS_SPAWN"],
  "sigstore_attestation_url": "https://sigstore.example/attest",
  "dashboard_url": "http://localhost:3000/alerts/alert-123"
}
```

The bot will:

1. Authenticate as the configured GitHub App installation for that repo.
2. Locate `package.json` (npm) or `pyproject.toml` / `requirements.txt`
   (pypi) in the default branch.
3. Apply a minimal, formatting-preserving edit to the manifest.
4. Push to branch `sentinel/safe-pin/<alert_id>`.
5. Open a PR titled `Safe-Pin: replace <pkg>@<old> with <new>` with
   capability-drift evidence + a Sigstore attestation link.

Lockfile regeneration is intentionally delegated to the consumer's CI
(`pnpm install`, `uv lock`, ...) so the bot stays language-agnostic and
does not need to run npm/uv inside its container.

## GitHub App registration

Out-of-band, register a GitHub App in your org with these settings.

- **Homepage URL**: `https://github.com/your-org/sentinel`
- **Webhook URL**: `https://safe-pin.your-org.example/webhook`
- **Webhook secret**: any 32+ byte secret; store as `GH_APP_WEBHOOK_SECRET`.
- **Permissions** (Repository):
  - Contents: Read & Write
  - Pull requests: Read & Write
  - Metadata: Read-only (default)
- **Events**: none required for the basic flow; subscribe to
  `pull_request` if you want close-loop tracking.
- After creation, download the **private key** (`*.pem`) and set as
  `GH_APP_PRIVATE_KEY` (replace newlines with `\n` for env injection).
- Install the App on the repos you want Sentinel to be able to patch.

## Configuration

| Env var                   | Required | Purpose                                  |
| ------------------------- | -------- | ---------------------------------------- |
| `GH_APP_ID`               | yes      | Numeric ID of the GitHub App             |
| `GH_APP_PRIVATE_KEY`      | yes      | PEM contents; `\n` accepted as literal   |
| `GH_APP_WEBHOOK_SECRET`   | future   | Webhook HMAC validation (not yet)        |
| `PORT`                    | no       | Listen port (default `3002`)             |

## Test

```bash
pnpm install
pnpm test           # node --test
```

Octokit calls in `github.js` are mocked indirectly: `patch.js` and
`render.js` are pure functions and have full unit coverage; the
integration helpers in `github.js` are exercised in the dev stack
against a throwaway repo. CI never calls GitHub.
