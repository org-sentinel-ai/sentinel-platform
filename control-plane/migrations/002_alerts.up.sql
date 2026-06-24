CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_id TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'SUPPRESSED', 'RESOLVED')),
    rule_id TEXT,
    rule_name TEXT,
    rule_description TEXT,
    trigger_event JSONB,
    related_events JSONB,
    service_name TEXT,
    service_id TEXT,
    namespace TEXT,
    package_name TEXT,
    package_version TEXT,
    anomaly_type TEXT,
    score REAL,
    blocked BOOLEAN NOT NULL DEFAULT false,
    safe_pin_pr_url TEXT,
    safe_pin_pr_status TEXT,
    post_mortem_url TEXT,
    assigned_to TEXT,
    notes TEXT,
    labels JSONB
);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_service ON alerts(service_name, namespace);
