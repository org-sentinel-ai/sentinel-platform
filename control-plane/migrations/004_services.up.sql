CREATE TABLE IF NOT EXISTS services (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id TEXT NOT NULL UNIQUE,
    service_name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    cluster_name TEXT,
    primary_language TEXT,
    languages TEXT[],
    pod_names TEXT[],
    node_names TEXT[],
    deployment_name TEXT,
    dependencies JSONB,
    observed_capabilities TEXT[],
    risk_score REAL,
    open_alert_count INT NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    labels JSONB
);

CREATE INDEX IF NOT EXISTS idx_services_name ON services(service_name, namespace);
CREATE INDEX IF NOT EXISTS idx_services_cluster ON services(cluster_name);
