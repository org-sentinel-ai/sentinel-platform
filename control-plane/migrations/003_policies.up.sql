CREATE TABLE IF NOT EXISTS policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT,
    action TEXT NOT NULL CHECK (action IN ('LOG', 'ALERT', 'BLOCK', 'KILL')),
    service_names TEXT[],
    namespaces TEXT[],
    package_names TEXT[],
    conditions JSONB,
    allowed_capabilities TEXT[],
    denied_capabilities TEXT[],
    cidr_rules JSONB,
    port_rules JSONB,
    domain_rules JSONB,
    novelty_detection BOOLEAN NOT NULL DEFAULT false,
    capability_drift BOOLEAN NOT NULL DEFAULT false,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT,
    labels JSONB
);

CREATE INDEX IF NOT EXISTS idx_policies_enabled ON policies(enabled);
