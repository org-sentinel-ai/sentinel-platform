-- Service-to-service edges derived from OTLP traces.
-- Coalesced upserts with a 1-minute window to avoid hot-row writes.
CREATE TABLE IF NOT EXISTS service_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    src_service TEXT NOT NULL,
    dst_service TEXT NOT NULL,
    edge_type TEXT NOT NULL CHECK (edge_type IN ('http', 'grpc', 'kafka', 'db')),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    call_count_24h BIGINT NOT NULL DEFAULT 0,
    UNIQUE(src_service, dst_service, edge_type)
);

CREATE INDEX IF NOT EXISTS idx_service_edges_src ON service_edges(src_service);
CREATE INDEX IF NOT EXISTS idx_service_edges_dst ON service_edges(dst_service);
CREATE INDEX IF NOT EXISTS idx_service_edges_last_seen ON service_edges(last_seen);
