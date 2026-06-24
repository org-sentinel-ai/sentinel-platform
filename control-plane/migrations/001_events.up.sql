CREATE TABLE IF NOT EXISTS events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id TEXT NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    service_name TEXT,
    service_id TEXT,
    namespace TEXT,
    pod_name TEXT,
    node_name TEXT,
    container_id TEXT,
    pid BIGINT,
    tid BIGINT,
    process_name TEXT,
    command_line TEXT,
    language TEXT,
    package_name TEXT,
    package_version TEXT,
    package_path TEXT,
    function_name TEXT,
    file_name TEXT,
    line_number INT,
    syscall_name TEXT,
    dst_ip TEXT,
    dst_port INT,
    dst_domain TEXT,
    protocol TEXT,
    file_path TEXT,
    file_operation TEXT,
    capability TEXT,
    labels JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_service ON events(service_name, namespace);
CREATE INDEX IF NOT EXISTS idx_events_package ON events(package_name, package_version);
CREATE INDEX IF NOT EXISTS idx_events_dst ON events(dst_ip, dst_port);
CREATE INDEX IF NOT EXISTS idx_events_capability ON events(capability);

-- Novelty detection helper: first-seen (service, package, dst_ip) in 14 days
CREATE TABLE IF NOT EXISTS service_package_destinations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    package_name TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INT,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(service_name, namespace, package_name, dst_ip, dst_port)
);

CREATE INDEX IF NOT EXISTS idx_spd_lookup ON service_package_destinations(service_name, namespace, package_name, dst_ip);
