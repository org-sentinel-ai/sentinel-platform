# KPI Endpoints

The control-plane exposes a single REST endpoint that returns the four
strategy-level KPIs defined in STRATEGY.md §9.

## `GET /api/v1/kpis`

Returns JSON with the following fields:

| Field | Type | Description |
|---|---|---|
| `prs_merged_within_7_days_pct` | float | Percentage of Safe-Pin PRs that were merged within 7 days of opening. Measures developer trust in Sentinel suggestions. Target ≥ 40%. |
| `kills_flagged_pre_install_pct` | float | Percentage of runtime kills (blocked=true alerts) where the package was also present in `scan_findings`. Measures whether the 3-gate story (AST → runtime → kill) is holding. Target ≥ 60%. |
| `pre_cve_count` | int | Number of `scan_findings` rows where `osv_known_at_scan = false`. These are packages Sentinel flagged before OSV published a CVE. Target ≥ 1/month per design-partner cluster. |
| `avg_install_to_first_kill_days` | float | Average days between `agent_installs.installed_at` and the first subsequent blocked alert for that cluster. Measures land quality. Target ≤ 14 days. |

### Example

```bash
curl -s http://localhost:8080/api/v1/kpis | jq
```

```json
{
  "prs_merged_within_7_days_pct": 45.0,
  "kills_flagged_pre_install_pct": 62.5,
  "pre_cve_count": 3,
  "avg_install_to_first_kill_days": 8.3
}
```

## Data model

Three new tables power these metrics:

- `agent_installs` — one row per cluster agent installation.
- `scan_findings` — one row per AST-engine scan finding, with `osv_known_at_scan` tracking whether OSV already knew about the vulnerability at scan time.
- `safe_pin_prs` — one row per Safe-Pin PR opened by the forensics pipeline, with `opened_at` and `merged_at` timestamps.

Backfills for historical data are left to the operator (e.g. `INSERT INTO agent_installs ...` for existing clusters).
