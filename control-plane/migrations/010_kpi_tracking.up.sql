-- KPI tracking tables for SEN-41

CREATE TABLE IF NOT EXISTS agent_installs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    cluster_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT,
    severity TEXT,
    osv_known_at_scan BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_package ON scan_findings(package, version);
CREATE INDEX IF NOT EXISTS idx_scan_findings_osv ON scan_findings(osv_known_at_scan);

CREATE TABLE IF NOT EXISTS safe_pin_prs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id TEXT NOT NULL,
    opened_at TIMESTAMPTZ,
    merged_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_safe_pin_prs_alert ON safe_pin_prs(alert_id);
CREATE INDEX IF NOT EXISTS idx_safe_pin_prs_dates ON safe_pin_prs(opened_at, merged_at);
