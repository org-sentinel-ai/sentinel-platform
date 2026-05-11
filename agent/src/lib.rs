//! Sentinel node-local eBPF agent (userspace).
//!
//! Responsibilities:
//!
//! * Load the BPF object compiled from `agent/agent-ebpf/`.
//! * Attach kprobe / uprobe / LSM / tracepoint programs.
//! * Consume the `CONNECT_EVENTS`, `PYTHON_FRAMES`, and `AUDIT_EVENTS`
//!   ringbufs.
//! * Resolve per-PID pod context, Python frame attribution, and
//!   Node.js JIT package attribution.
//! * Synchronise policy decisions into the BPF enforcement maps.
//!
//! Build-target portability: the agent compiles on macOS (developer
//! host) in "observation only" mode — every Linux-specific operation
//! is gated behind `#[cfg(target_os = "linux")]` and returns success
//! after logging on other platforms.

#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;
#[allow(unused_imports)]
use tracing::{debug, error, info, warn};

pub mod events;
pub mod nodejs;
pub mod perf_map; // re-export of the perf-map helpers used in tests
pub mod pod_context;
pub mod policy;
pub mod policy_map;
pub mod python;
pub mod runtime_detect;
pub mod telemetry;

// Legacy module name — keep the old path available so any out-of-tree
// callers depending on `agent::proc` keep compiling.  New code should
// use `agent::pod_context`.
pub mod proc {
    pub use crate::pod_context::*;
}

use crate::events::ConnectEvent;
use crate::pod_context::PodContextCache;
use crate::policy_map::PolicyMap;
use crate::telemetry::{EventBuilder, TelemetryPipeline};

/// AgentConfig drives the behaviour of the node-local daemon.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub node_name: String,
    pub cluster_name: String,
    pub control_plane_endpoint: String,
    pub enable_blocking: bool,
    pub enable_python_uprobes: bool,
    pub enable_nodejs_uprobes: bool,
    /// "shadow" = audit-only verdicts; "enforce" = real -EPERM / SIGKILL.
    pub enforcement_mode: EnforcementMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementMode {
    Shadow,
    Enforce,
}

impl Default for EnforcementMode {
    fn default() -> Self {
        EnforcementMode::Shadow
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            node_name: std::env::var("NODE_NAME").unwrap_or_else(|_| "unknown".into()),
            cluster_name: std::env::var("CLUSTER_NAME").unwrap_or_else(|_| "unknown".into()),
            control_plane_endpoint: std::env::var("CONTROL_PLANE_ENDPOINT")
                .unwrap_or_else(|_| "http://localhost:50051".into()),
            enable_blocking: false,
            enable_python_uprobes: true,
            enable_nodejs_uprobes: true,
            enforcement_mode: EnforcementMode::Shadow,
        }
    }
}

/// Reports which enforcement primitives are live on this kernel.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnforcementCapabilities {
    pub lsm_available: bool,
    pub kprobe_fallback: bool,
}

/// SentinelAgent is the top-level coordinator.
pub struct SentinelAgent {
    config: AgentConfig,
    pipeline: TelemetryPipeline,
    pod_cache: PodContextCache,
    policy_map: PolicyMap,
    caps: EnforcementCapabilities,
    #[cfg(target_os = "linux")]
    ebpf: Arc<Mutex<aya::Ebpf>>,
}

impl SentinelAgent {
    pub async fn new(config: AgentConfig) -> anyhow::Result<Self> {
        info!(?config, "initialising Sentinel agent");

        let pipeline = TelemetryPipeline::new(&config.control_plane_endpoint).await?;
        let pod_cache = PodContextCache::new();
        let policy_map = PolicyMap::new();

        #[cfg(target_os = "linux")]
        {
            let (ebpf, caps) = load_and_attach(&config).await?;
            Ok(Self {
                config,
                pipeline,
                pod_cache,
                policy_map,
                caps,
                ebpf: Arc::new(Mutex::new(ebpf)),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            warn!("non-Linux host detected — running in observation-only stub mode");
            Ok(Self {
                config,
                pipeline,
                pod_cache,
                policy_map,
                caps: EnforcementCapabilities::default(),
            })
        }
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        info!("agent running — press Ctrl-C to stop");

        // Kubelet pod watcher.  On non-Kubernetes hosts the watcher
        // exits gracefully on the first connection failure.
        let node_name = self.config.node_name.clone();
        let cache = self.pod_cache.clone();
        tokio::spawn(async move {
            pod_context::run_kubelet_watcher(cache, node_name, Duration::from_secs(15)).await;
        });

        #[cfg(target_os = "linux")]
        {
            // Spawn per-binary uprobe attach loop for Python.
            if self.config.enable_python_uprobes {
                let ebpf = self.ebpf.clone();
                tokio::spawn(async move {
                    attach_python_uprobes_loop(ebpf).await;
                });
            }

            // Node.js: discover and parse perf-maps.  No kernel attach
            // needed beyond the existing tcp_connect kprobe.
            if self.config.enable_nodejs_uprobes {
                tokio::spawn(async move {
                    refresh_node_perf_maps_loop().await;
                });
            }

            let ebpf = self.ebpf.clone();
            let mut pipeline = self.pipeline.clone();
            let pod_cache = self.pod_cache.clone();
            let node_name = self.config.node_name.clone();
            let cluster_name = self.config.cluster_name.clone();
            tokio::spawn(async move {
                consume_ringbuf(ebpf, &mut pipeline, pod_cache, &node_name, &cluster_name).await;
            });
        }

        signal::ctrl_c().await?;
        info!("shutting down Sentinel agent");
        Ok(())
    }

    pub fn policy_map(&self) -> PolicyMap {
        self.policy_map.clone()
    }

    pub fn enforcement_capabilities(&self) -> EnforcementCapabilities {
        self.caps
    }
}

// =====================================================================
// Linux-only BPF loading + attach.
// =====================================================================

#[cfg(target_os = "linux")]
async fn load_and_attach(
    config: &AgentConfig,
) -> anyhow::Result<(aya::Ebpf, EnforcementCapabilities)> {
    use aya::programs::{KProbe, TracePoint};
    use aya::{include_bytes_aligned, Ebpf};

    #[cfg(debug_assertions)]
    let mut ebpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/agent"
    ))?;
    #[cfg(not(debug_assertions))]
    let mut ebpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/agent"
    ))?;

    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        warn!(error = %e, "failed to init eBPF logger");
    }

    // --- tcp_connect kprobe (mandatory) -------------------------------
    let kp: &mut KProbe = ebpf
        .program_mut("sentinel_tcp_connect")
        .ok_or_else(|| anyhow::anyhow!("sentinel_tcp_connect program missing"))?
        .try_into()?;
    kp.load()?;
    kp.attach("tcp_connect", 0)?;
    info!("attached kprobe: tcp_connect");

    // --- task_exit tracepoint (mandatory) -----------------------------
    if let Some(prog) = ebpf.program_mut("sentinel_task_exit") {
        let tp: &mut TracePoint = prog.try_into()?;
        tp.load()?;
        if let Err(e) = tp.attach("sched", "sched_process_exit") {
            warn!(error = %e, "failed to attach sched_process_exit tracepoint");
        } else {
            info!("attached tracepoint: sched/sched_process_exit");
        }
    }

    // --- LSM `socket_connect` (best-effort) ---------------------------
    let mut caps = EnforcementCapabilities {
        lsm_available: false,
        kprobe_fallback: true,
    };

    if config.enable_blocking || config.enforcement_mode == EnforcementMode::Enforce {
        match try_attach_lsm(&mut ebpf) {
            Ok(()) => {
                caps.lsm_available = true;
                caps.kprobe_fallback = false;
                info!("attached lsm/socket_connect — enforcement live via -EPERM");
            }
            Err(e) => {
                warn!(error = %e, "LSM hook unavailable; falling back to kprobe + SIGKILL");
            }
        }
    } else {
        debug!("enforcement disabled by config — not loading LSM hook");
    }

    // Publish capabilities into the AGENT_CONFIG map so the BPF code
    // knows whether the kprobe-fallback path is live.
    publish_agent_config(&mut ebpf, &caps, config)?;

    Ok((ebpf, caps))
}

#[cfg(target_os = "linux")]
fn try_attach_lsm(ebpf: &mut aya::Ebpf) -> anyhow::Result<()> {
    use aya::programs::Lsm;
    use aya::Btf;
    let prog = ebpf
        .program_mut("sentinel_lsm_socket_connect")
        .ok_or_else(|| anyhow::anyhow!("LSM program missing"))?;
    let lsm: &mut Lsm = prog.try_into()?;
    let btf = Btf::from_sys_fs()?;
    lsm.load("socket_connect", &btf)?;
    lsm.attach()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn publish_agent_config(
    ebpf: &mut aya::Ebpf,
    caps: &EnforcementCapabilities,
    config: &AgentConfig,
) -> anyhow::Result<()> {
    use aya::maps::Array;
    // `map_mut` returns `Option<&mut Map>`; Aya's `Array::try_from` is
    // generic over anything that borrows a `MapData`, so we pass the
    // `&mut Map` directly.
    let map = ebpf
        .map_mut("AGENT_CONFIG")
        .ok_or_else(|| anyhow::anyhow!("AGENT_CONFIG map missing"))?;
    let mut arr: Array<_, u32> = Array::try_from(map)?;
    let mut flags: u32 = 0;
    if config.enable_blocking || config.enforcement_mode == EnforcementMode::Enforce {
        flags |= 1; // CFG_ENFORCEMENT_ENABLED
    }
    if caps.lsm_available {
        flags |= 2; // CFG_LSM_AVAILABLE
    }
    arr.set(0, flags, 0)?;
    debug!(flags, "published AGENT_CONFIG flags to BPF");
    Ok(())
}

// =====================================================================
// Periodic uprobe attach loop — Python.
// =====================================================================

#[cfg(target_os = "linux")]
async fn attach_python_uprobes_loop(ebpf: Arc<Mutex<aya::Ebpf>>) {
    use aya::programs::UProbe;
    use std::collections::HashSet;
    let mut attached: HashSet<std::path::PathBuf> = HashSet::new();

    loop {
        let interpreters = python::discover_interpreters();
        for bin in interpreters {
            if attached.contains(&bin) {
                continue;
            }
            let mut guard = ebpf.lock().await;
            let prog = match guard.program_mut("sentinel_python_eval_frame") {
                Some(p) => p,
                None => {
                    error!("sentinel_python_eval_frame program missing");
                    break;
                }
            };
            let up: &mut UProbe = match prog.try_into() {
                Ok(u) => u,
                Err(e) => {
                    warn!(error = %e, "python uprobe is not a UProbe");
                    break;
                }
            };
            // Aya requires load() once per program; subsequent attach()
            // calls bind to additional targets.  We tolerate the
            // "AlreadyLoaded" error.
            let _ = up.load();
            match up.attach(Some("_PyEval_EvalFrameDefault"), 0, &bin, None) {
                Ok(_) => {
                    info!(path = %bin.display(), "attached CPython uprobe");
                    attached.insert(bin);
                }
                Err(e) => {
                    warn!(error = %e, path = %bin.display(), "failed to attach CPython uprobe");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

// =====================================================================
// Node.js: keep perf-maps fresh.  No BPF attach needed — the existing
// kprobe handles the syscall and userspace correlates by pid/IP.
// =====================================================================

async fn refresh_node_perf_maps_loop() {
    loop {
        let pids = nodejs::discover_node_pids();
        debug!(node_pids = pids.len(), "scanned for node processes");
        // The perf-map cache lazy-refreshes on lookup; this loop only
        // exists so the discovery cadence is bounded and so the agent
        // emits a periodic heartbeat log line we can grep in tests.
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

// =====================================================================
// Ringbuf consumer.
// =====================================================================

#[cfg(target_os = "linux")]
async fn consume_ringbuf(
    ebpf: Arc<Mutex<aya::Ebpf>>,
    pipeline: &mut TelemetryPipeline,
    pod_cache: PodContextCache,
    node_name: &str,
    cluster_name: &str,
) {
    use aya::maps::RingBuf as AyaRingBuf;
    let mut guard = ebpf.lock().await;
    let map = match guard.take_map("CONNECT_EVENTS") {
        Some(m) => m,
        None => {
            error!("CONNECT_EVENTS map missing");
            return;
        }
    };
    drop(guard);
    let mut rb = match AyaRingBuf::try_from(map) {
        Ok(rb) => rb,
        Err(e) => {
            error!(error = %e, "failed to open CONNECT_EVENTS ringbuf");
            return;
        }
    };

    info!("ringbuf consumer started");
    loop {
        if let Some(item) = rb.next() {
            // Safety: BPF only writes ConnectEvent structs into this ringbuf.
            let evt: ConnectEvent =
                unsafe { core::ptr::read_unaligned(item.as_ptr() as *const ConnectEvent) };
            process_event(evt, pipeline, &pod_cache, node_name, cluster_name).await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
async fn consume_ringbuf(
    _pipeline: &mut TelemetryPipeline,
    _pod_cache: PodContextCache,
    _node_name: &str,
    _cluster_name: &str,
) {
    // No-op stub for dev hosts.
}

/// Shared event-processing core, factored out so unit tests and the
/// non-Linux fallback can drive it with synthetic events.
pub async fn process_event(
    event: ConnectEvent,
    pipeline: &mut TelemetryPipeline,
    pod_cache: &PodContextCache,
    node_name: &str,
    cluster_name: &str,
) {
    let octets = event.dst_ip.to_be_bytes();
    let dst_ip_str = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
    let dst_port_host = u16::from_be(event.dst_port);

    debug!(
        pid = event.pid,
        tgid = event.tgid,
        dst = %dst_ip_str,
        port = dst_port_host,
        action = event.enforcement_action,
        "tcp_connect event"
    );

    let pod_meta = pod_cache.resolve(event.tgid);

    let mut builder = EventBuilder::new()
        .event_id(uuid::Uuid::new_v4().to_string())
        .timestamp(chrono::Utc::now())
        .pid(event.pid as i64)
        .tid(event.tgid as i64)
        .syscall_name("tcp_connect")
        .dst_ip(dst_ip_str)
        .dst_port(dst_port_host as i32)
        .protocol("tcp")
        .capability("NETWORK_EGRESS")
        .node_name(node_name)
        .cluster_name(cluster_name);

    if let Some(meta) = pod_meta {
        builder = builder
            .pod_name(&meta.pod_name)
            .namespace(&meta.namespace)
            .container_id(&meta.container_id);
        if !meta.service_name.is_empty() && meta.pod_name.is_empty() {
            builder = builder.service_name(&meta.service_name);
        }
    }

    // Per-runtime attribution — try Python first, then Node.
    if let Some(frame) = python::resolve_frame(event.tgid, 0) {
        builder = builder
            .language("python")
            .package_name(&frame.package_name.unwrap_or_default())
            .function_name(&frame.function)
            .file_name(&frame.filename);
    } else if event.user_ip != 0 {
        if let Some(frame) = nodejs::resolve_frame(event.tgid, event.user_ip) {
            builder = builder
                .language("nodejs")
                .package_name(&frame.package_name)
                .function_name(&frame.function)
                .file_name(&frame.filename);
        }
    }

    let evt = builder.build();
    if let Err(e) = pipeline.submit_event(evt).await {
        warn!(error = %e, "failed to submit event");
    }
}
