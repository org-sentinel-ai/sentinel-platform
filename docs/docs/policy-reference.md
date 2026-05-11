---
sidebar_position: 6
---

# Policy reference

Sentinel evaluates a small declarative policy DSL against every alert
candidate before persisting it. Policies live as rows in the
`policies` table and are reloadable at runtime.

## Capabilities

Capabilities are the foundational unit; see PRD §2.3.

| Capability        | Detected by                                  |
| ----------------- | -------------------------------------------- |
| `NETWORK_EGRESS`  | AST engine + agent's `tcp_connect` probe     |
| `FILE_WRITE`      | AST engine + agent's `openat(O_WRONLY)` probe|
| `PROCESS_SPAWN`   | AST engine + agent's `execve` probe          |
| `CRYPTO_PRIMITIVE`| AST engine                                   |
| `ENV_READ`        | AST engine                                   |
| `DYNAMIC_EVAL`    | AST engine                                   |

## Rule shape (today)

```yaml
- id: imds-egress
  description: "Block connect to AWS instance metadata service"
  match:
    syscall: tcp_connect
    dst_ip: 169.254.169.254
  severity: CRITICAL
  action: alert
```

```yaml
- id: capability-drift
  description: "New NETWORK_EGRESS capability versus baseline"
  match:
    drift:
      added: [NETWORK_EGRESS]
  severity: HIGH
  action: alert
```

## Actions

| Action     | Effect                                                |
| ---------- | ----------------------------------------------------- |
| `alert`    | Persist + emit Slack notification (default)           |
| `safe-pin` | Trigger Safe-Pin Bot to open a remediation PR         |
| `forensic` | Escalate to Tier-2 forensics for a post-mortem        |
| `suppress` | Persist but do not notify                             |
