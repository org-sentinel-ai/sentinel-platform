CREATE TABLE IF NOT EXISTS suppressions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    created_by TEXT NOT NULL,
    reason TEXT,
    service_name TEXT,
    namespace TEXT,
    package_name TEXT,
    dst_ip TEXT,
    dst_port INT,
    -- Partial index: only active rules
    CONSTRAINT chk_at_least_one_dimension CHECK (
        service_name IS NOT NULL OR
        namespace IS NOT NULL OR
        package_name IS NOT NULL OR
        dst_ip IS NOT NULL OR
        dst_port IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS idx_suppressions_expires ON suppressions(expires_at);
