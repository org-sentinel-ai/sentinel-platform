use tracing::debug;

/// Hot-reloadable policy cache held in userspace.
///
/// The agent polls the control plane for policy updates and materialises
/// them into BPF `BPF_MAP_TYPE_HASH` entries so that the BPF programs
/// can make ALLOW / DENY decisions without exiting to userspace.

#[derive(Debug, Clone, Default)]
pub struct PolicyCache {
    pub policies: Vec<crate::policy::Policy>,
    pub version: u64,
}

impl PolicyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn refresh(&mut self) {
        debug!("refreshing policy cache from control plane");
        // Week 3 deliverable: gRPC call to PolicyService, diff, push to BPF maps.
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub policy_id: String,
    pub action: PolicyAction,
    pub service_names: Vec<String>,
    pub package_names: Vec<String>,
    pub allowed_capabilities: Vec<String>,
    pub denied_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    Log,
    Alert,
    Block,
    Kill,
}
