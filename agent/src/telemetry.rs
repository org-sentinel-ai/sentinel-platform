use chrono::{DateTime, Utc};
use prost_types::Timestamp;
use std::io::Write;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Path of the attribution-benchmark NDJSON sink, read once from
/// `SENTINEL_ATTRBENCH_NDJSON`. `None` (the default) disables the sink
/// entirely — this tap exists only for the package→syscall attribution
/// accuracy harness (agent/tests/attribution), never in production.
fn attrbench_sink_path() -> Option<&'static str> {
    static SINK: OnceLock<Option<String>> = OnceLock::new();
    SINK.get_or_init(|| std::env::var("SENTINEL_ATTRBENCH_NDJSON").ok())
        .as_deref()
}

/// Serialize the attribution tuple of one event to a single NDJSON line,
/// with field names mirroring proto `sentinel.v1.Event` exactly so the Go
/// scorer's `Attribution` struct (tests/attribution/runner/score.go) can
/// decode it verbatim. Pure (no I/O) so it is unit-testable without env.
fn attrbench_line(ev: &EventBuilder) -> String {
    // Hand-built so the key order is stable and the dependency surface is
    // just serde_json's string escaping (handles quotes/backslashes in
    // file paths). Numeric line_number is emitted unquoted.
    serde_json::json!({
        "language": ev.language,
        "package_name": ev.package_name,
        "package_version": ev.package_version,
        "file_name": ev.file_name,
        "line_number": ev.line_number,
        "syscall_name": ev.syscall_name,
    })
    .to_string()
}

/// Best-effort append of one attribution record to the benchmark sink.
/// Never panics and never propagates errors: a failing debug tap must not
/// disturb the agent's real event path. No-op when the sink is unset.
fn write_attrbench(ev: &EventBuilder) {
    let Some(path) = attrbench_sink_path() else {
        return;
    };
    // The harness only scores *attributed* syscalls — events with no resolved
    // language never match a ground-truth tuple. Skipping them keeps the sink to
    // the records the scorer actually uses and bounds it against unattributed
    // connect noise (e.g. spurious events on a mismatched-offset kernel).
    if ev.language.is_empty() {
        return;
    }
    let line = attrbench_line(ev);
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(mut f) => {
            if let Err(e) = writeln!(f, "{line}") {
                warn!(error = %e, path, "attrbench sink write failed");
            }
        }
        Err(e) => warn!(error = %e, path, "attrbench sink open failed"),
    }
}

/// Grooms raw events into TelemetryEnvelope and ships them to the
/// control plane via gRPC.
#[derive(Debug, Clone)]
pub struct TelemetryPipeline {
    endpoint: String,
    agent_id: String,
    sequence: u64,
}

impl TelemetryPipeline {
    pub async fn new(endpoint: &str) -> anyhow::Result<Self> {
        Ok(Self {
            endpoint: endpoint.to_string(),
            agent_id: uuid::Uuid::new_v4().to_string(),
            sequence: 0,
        })
    }

    pub async fn emit_heartbeat(&mut self) -> anyhow::Result<()> {
        info!(
            agent_id = %self.agent_id,
            seq = self.sequence,
            endpoint = %self.endpoint,
            "heartbeat"
        );
        self.sequence += 1;
        Ok(())
    }

    pub async fn submit_event(
        &mut self,
        event: crate::telemetry::EventBuilder,
    ) -> anyhow::Result<()> {
        // Attribution-accuracy harness tap: when SENTINEL_ATTRBENCH_NDJSON is
        // set, mirror this event's resolution tuple to the NDJSON sink the Go
        // scorer reads. No-op (and zero cost beyond one branch) otherwise.
        write_attrbench(&event);

        // Week 2: gRPC SubmitEvent call to control plane.
        // For now, log the structured event so integration tests can grep it.
        info!(
            agent_id = %self.agent_id,
            seq = self.sequence,
            event = ?event,
            "submitted event"
        );
        self.sequence += 1;
        Ok(())
    }
}

/// Fluent builder for constructing a Sentinel Event protobuf.
#[derive(Debug, Default, Clone)]
pub struct EventBuilder {
    event_id: String,
    timestamp: DateTime<Utc>,
    service_name: String,
    service_id: String,
    namespace: String,
    pod_name: String,
    node_name: String,
    container_id: String,
    cluster_name: String,
    pid: i64,
    tid: i64,
    process_name: String,
    command_line: String,
    language: String,
    package_name: String,
    package_version: String,
    package_path: String,
    function_name: String,
    file_name: String,
    line_number: i32,
    syscall_name: String,
    dst_ip: String,
    dst_port: i32,
    dst_domain: String,
    protocol: String,
    capability: String,
    enforcement_action: u8,
}

impl EventBuilder {
    pub fn new() -> Self {
        Self {
            timestamp: Utc::now(),
            ..Default::default()
        }
    }

    pub fn event_id(mut self, v: String) -> Self {
        self.event_id = v;
        self
    }
    pub fn timestamp(mut self, v: DateTime<Utc>) -> Self {
        self.timestamp = v;
        self
    }
    pub fn service_name(mut self, v: &str) -> Self {
        self.service_name = v.to_string();
        self
    }
    pub fn service_id(mut self, v: &str) -> Self {
        self.service_id = v.to_string();
        self
    }
    pub fn namespace(mut self, v: &str) -> Self {
        self.namespace = v.to_string();
        self
    }
    pub fn pod_name(mut self, v: &str) -> Self {
        self.pod_name = v.to_string();
        self
    }
    pub fn node_name(mut self, v: &str) -> Self {
        self.node_name = v.to_string();
        self
    }
    pub fn container_id(mut self, v: &str) -> Self {
        self.container_id = v.to_string();
        self
    }
    pub fn cluster_name(mut self, v: &str) -> Self {
        self.cluster_name = v.to_string();
        self
    }
    pub fn pid(mut self, v: i64) -> Self {
        self.pid = v;
        self
    }
    pub fn tid(mut self, v: i64) -> Self {
        self.tid = v;
        self
    }
    pub fn process_name(mut self, v: &str) -> Self {
        self.process_name = v.to_string();
        self
    }
    pub fn command_line(mut self, v: &str) -> Self {
        self.command_line = v.to_string();
        self
    }
    pub fn language(mut self, v: &str) -> Self {
        self.language = v.to_string();
        self
    }
    pub fn package_name(mut self, v: &str) -> Self {
        self.package_name = v.to_string();
        self
    }
    pub fn package_version(mut self, v: &str) -> Self {
        self.package_version = v.to_string();
        self
    }
    pub fn package_path(mut self, v: &str) -> Self {
        self.package_path = v.to_string();
        self
    }
    pub fn function_name(mut self, v: &str) -> Self {
        self.function_name = v.to_string();
        self
    }
    pub fn file_name(mut self, v: &str) -> Self {
        self.file_name = v.to_string();
        self
    }
    pub fn line_number(mut self, v: i32) -> Self {
        self.line_number = v;
        self
    }
    pub fn syscall_name(mut self, v: &str) -> Self {
        self.syscall_name = v.to_string();
        self
    }
    pub fn dst_ip(mut self, v: String) -> Self {
        self.dst_ip = v;
        self
    }
    pub fn dst_port(mut self, v: i32) -> Self {
        self.dst_port = v;
        self
    }
    pub fn dst_domain(mut self, v: &str) -> Self {
        self.dst_domain = v.to_string();
        self
    }
    pub fn protocol(mut self, v: &str) -> Self {
        self.protocol = v.to_string();
        self
    }
    pub fn capability(mut self, v: &str) -> Self {
        self.capability = v.to_string();
        self
    }
    pub fn enforcement_action(mut self, v: u8) -> Self {
        self.enforcement_action = v;
        self
    }

    pub fn build(self) -> Self {
        self
    }
}

#[cfg(test)]
mod attrbench_tests {
    use super::*;

    #[test]
    fn attrbench_line_matches_runner_schema() {
        // Field names + types must decode into the Go scorer's Attribution
        // struct (tests/attribution/runner/score.go). A node "scoped" event.
        let ev = EventBuilder::new()
            .language("nodejs")
            .package_name("cross-spawn")
            .package_version("7.0.6")
            .file_name("/opt/attrbench/node/node_modules/cross-spawn/index.js")
            .line_number(0)
            .syscall_name("tcp_connect");

        let line = attrbench_line(&ev);
        let v: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(v["language"], "nodejs");
        assert_eq!(v["package_name"], "cross-spawn");
        assert_eq!(v["package_version"], "7.0.6");
        assert_eq!(
            v["file_name"],
            "/opt/attrbench/node/node_modules/cross-spawn/index.js"
        );
        assert_eq!(v["line_number"], 0); // numeric, not a string
        assert_eq!(v["syscall_name"], "tcp_connect");
    }

    #[test]
    fn attrbench_line_escapes_paths() {
        // Windows-ish path with backslashes must stay valid JSON.
        let ev = EventBuilder::new()
            .language("native")
            .file_name(r#"/weird/"quoted"\path"#)
            .syscall_name("openat");
        let line = attrbench_line(&ev);
        let v: serde_json::Value = serde_json::from_str(&line).expect("escaped JSON parses");
        assert_eq!(v["file_name"], r#"/weird/"quoted"\path"#);
    }

    #[test]
    fn write_attrbench_is_noop_without_env() {
        // With the env unset in this test process, the sink must not panic
        // and must not create files.
        let ev = EventBuilder::new().syscall_name("tcp_connect");
        write_attrbench(&ev); // no panic, no path → no-op
    }
}
