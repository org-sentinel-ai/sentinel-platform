use chrono::{DateTime, Utc};
use prost_types::Timestamp;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{error, info};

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
