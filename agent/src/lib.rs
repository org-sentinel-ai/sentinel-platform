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
pub mod golang;
pub mod jvm;
pub mod jvm_agent;
pub mod native;
pub mod nodejs;
pub mod perf_map; // re-export of the perf-map helpers used in tests
pub mod pod_context;
pub mod policy;
pub mod policy_map;
pub mod python;
pub mod runtime_detect;
pub mod slm;
pub mod telemetry;
pub mod xdp;

// Legacy module name — keep the old path available so any out-of-tree
// callers depending on `agent::proc` keep compiling.  New code should
// use `agent::pod_context`.
pub mod proc {
    pub use crate::pod_context::*;
}

use crate::events::ConnectEvent;
use crate::pod_context::PodContextCache;
use crate::policy_map::{EnforceVerdict, PolicyMap};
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
    pub enable_jvm_uprobes: bool,
    pub enable_go_uprobes: bool,
    pub enable_native_uprobes: bool,
    /// "shadow" = audit-only verdicts; "enforce" = real -EPERM / SIGKILL.
    pub enforcement_mode: EnforcementMode,
    /// Opt-in XDP attach (requires privileged NIC access).
    pub enable_xdp: bool,
    /// Network interface to attach the XDP program to.
    pub xdp_interface: String,
    /// HTTP endpoint of the Tier-1 SLM inference service.
    pub slm_url: String,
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
            enable_jvm_uprobes: true,
            enable_go_uprobes: true,
            enable_native_uprobes: true,
            enforcement_mode: EnforcementMode::Shadow,
            enable_xdp: false,
            xdp_interface: "eth0".into(),
            slm_url: std::env::var("SLM_URL").unwrap_or_else(|_| "http://localhost:8084".into()),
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
    slm_client: Option<slm::SlmClient>,
    caps: EnforcementCapabilities,
    xdp_manager: Option<xdp::XdpManager>,
    #[cfg(target_os = "linux")]
    ebpf: Arc<Mutex<aya::Ebpf>>,
}

impl SentinelAgent {
    pub async fn new(config: AgentConfig) -> anyhow::Result<Self> {
        info!(?config, "initialising Sentinel agent");

        let pipeline = TelemetryPipeline::new(&config.control_plane_endpoint).await?;
        let pod_cache = PodContextCache::new();
        let policy_map = PolicyMap::new();
        let slm_client = if config.slm_url.is_empty() {
            None
        } else {
            Some(slm::SlmClient::new(&config.slm_url))
        };

        #[cfg(target_os = "linux")]
        {
            let (ebpf, caps, xdp_manager) = load_and_attach(&config).await?;
            Ok(Self {
                config,
                pipeline,
                pod_cache,
                policy_map,
                slm_client,
                caps,
                xdp_manager,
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
                slm_client,
                caps: EnforcementCapabilities::default(),
                xdp_manager: None,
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

            // JVM: discover and parse perf-maps.
            if self.config.enable_jvm_uprobes {
                tokio::spawn(async move {
                    refresh_jvm_perf_maps_loop().await;
                });
            }

            // Go: discover and parse perf-maps / symbol tables.
            if self.config.enable_go_uprobes {
                tokio::spawn(async move {
                    refresh_go_perf_maps_loop().await;
                });
            }

            // Native: discover native PIDs for frame-pointer / symbol attribution.
            if self.config.enable_native_uprobes {
                tokio::spawn(async move {
                    refresh_native_maps_loop().await;
                });
            }

            let ebpf = self.ebpf.clone();
            let mut pipeline = self.pipeline.clone();
            let pod_cache = self.pod_cache.clone();
            let policy_map = self.policy_map.clone();
            let slm_client = self.slm_client.clone();
            let node_name = self.config.node_name.clone();
            let cluster_name = self.config.cluster_name.clone();
            tokio::spawn(async move {
                consume_ringbuf(
                    ebpf,
                    &mut pipeline,
                    pod_cache,
                    policy_map,
                    slm_client,
                    &node_name,
                    &cluster_name,
                )
                .await;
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
) -> anyhow::Result<(aya::Ebpf, EnforcementCapabilities, Option<xdp::XdpManager>)> {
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

    // --- openat kprobe (file-open observation; best-effort) -----------
    if let Some(prog) = ebpf.program_mut("sentinel_openat") {
        let op: &mut KProbe = prog.try_into()?;
        op.load()?;
        // do_sys_openat2 backs open(2)/openat(2)/openat2(2) on modern kernels.
        if let Err(e) = op.attach("do_sys_openat2", 0) {
            warn!(error = %e, "failed to attach openat kprobe (do_sys_openat2)");
        } else {
            info!("attached kprobe: do_sys_openat2 (openat)");
        }
    }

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

    // --- XDP (optional, opt-in) ---------------------------------------
    let xdp_manager = if config.enable_xdp {
        match xdp::XdpManager::new(&mut ebpf, &config.xdp_interface) {
            Ok(mgr) => {
                info!(iface = %config.xdp_interface, "XDP ingress enforcement active");
                Some(mgr)
            }
            Err(e) => {
                warn!(error = %e, iface = %config.xdp_interface, "failed to attach XDP program");
                None
            }
        }
    } else {
        debug!("XDP disabled by config");
        None
    };

    Ok((ebpf, caps, xdp_manager))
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
            // `_PyEval_EvalFrameDefault` lives in libpython*.so for shared
            // CPython builds; attach to the file that actually exports it.
            let bin = python::eval_frame_symbol_file(&bin);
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
// JVM: keep perf-maps fresh and attempt JVMTI attach.
// =====================================================================

async fn refresh_jvm_perf_maps_loop() {
    loop {
        let pids = jvm::discover_jvm_pids();
        debug!(jvm_pids = pids.len(), "scanned for java processes");
        #[cfg(target_os = "linux")]
        {
            jvm_agent::attach_all(&pids);
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

// =====================================================================
// Go: keep perf-maps fresh.  No BPF attach needed for the userspace
// half — the existing kprobe handles the syscall and userspace
// correlates by pid/IP.
// =====================================================================

async fn refresh_go_perf_maps_loop() {
    loop {
        let pids = golang::discover_go_pids();
        debug!(go_pids = pids.len(), "scanned for go processes");
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

// =====================================================================
// Native: keep native PID set fresh for frame-pointer / symbol attribution.
// =====================================================================

async fn refresh_native_maps_loop() {
    loop {
        let pids = native::discover_native_pids();
        debug!(native_pids = pids.len(), "scanned for native processes");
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
    policy_map: PolicyMap,
    slm_client: Option<slm::SlmClient>,
    node_name: &str,
    cluster_name: &str,
) {
    use aya::maps::stack_trace::StackTraceMap;
    use aya::maps::RingBuf as AyaRingBuf;
    let mut guard = ebpf.lock().await;
    let map = match guard.take_map("CONNECT_EVENTS") {
        Some(m) => m,
        None => {
            error!("CONNECT_EVENTS map missing");
            return;
        }
    };
    // STACK_TRACES holds the userspace call stacks referenced by each event's
    // stack_id; absence is non-fatal (attribution just degrades).
    let stack_map = guard
        .take_map("STACK_TRACES")
        .and_then(|m| StackTraceMap::try_from(m).ok());
    drop(guard);
    if stack_map.is_none() {
        warn!("STACK_TRACES map missing — stack-walk attribution disabled");
    }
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
            // Resolve the captured userspace stack to a list of IPs (innermost
            // first) for the per-runtime frame walk in process_event.
            let stack_ips: Vec<u64> = if evt.stack_id >= 0 {
                stack_map
                    .as_ref()
                    .and_then(|st| st.get(&(evt.stack_id as u32), 0).ok())
                    .map(|trace| trace.frames().iter().map(|f| f.ip).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            debug!(
                pid = evt.pid,
                tgid = evt.tgid,
                syscall_kind = evt.syscall_kind,
                stack_id = evt.stack_id,
                frames = stack_ips.len(),
                py_frame_ptr = evt.py_frame_ptr,
                "ringbuf event"
            );
            process_event(
                evt,
                &stack_ips,
                pipeline,
                &pod_cache,
                &policy_map,
                slm_client.as_ref(),
                node_name,
                cluster_name,
            )
            .await;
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
    _policy_map: PolicyMap,
    _slm_client: Option<slm::SlmClient>,
    _node_name: &str,
    _cluster_name: &str,
) {
    // No-op stub for dev hosts.
}

/// Shared event-processing core, factored out so unit tests and the
/// non-Linux fallback can drive it with synthetic events.
/// The agent's own PID, cached on first use. Connect events from this PID are
/// the agent's own egress and must never be attributed (see `process_event`).
fn agent_pid() -> u32 {
    use std::sync::OnceLock;
    static PID: OnceLock<u32> = OnceLock::new();
    *PID.get_or_init(std::process::id)
}

/// Go's own runtime/standard-library packages — frames in these sit between the
/// syscall and the application package on the stack and must be skipped.
fn is_go_runtime_package(pkg: &str) -> bool {
    pkg == "runtime"
        || pkg == "syscall"
        || pkg == "internal"
        || pkg.starts_with("runtime/")
        || pkg.starts_with("internal/")
}

/// The C library / dynamic loader / common runtime shared objects. Their
/// build-ids are never the "package" that triggered a syscall, so native frames
/// in these are skipped during the stack walk.
fn is_system_library(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.starts_with("ld-")
        || file.starts_with("libc")
        || file.starts_with("libpthread")
        || file.starts_with("libm")
        || file.starts_with("libdl")
        || file.starts_with("libgcc")
        || file.starts_with("libstdc++")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/usr/lib/")
}

pub async fn process_event(
    mut event: ConnectEvent,
    stack_ips: &[u64],
    pipeline: &mut TelemetryPipeline,
    pod_cache: &PodContextCache,
    policy_map: &PolicyMap,
    slm_client: Option<&slm::SlmClient>,
    node_name: &str,
    cluster_name: &str,
) {
    // Drop the agent's own egress. The agent opens TCP connections itself
    // (Tier-1 SLM, control-plane gRPC, kubelet polls); attributing them feeds a
    // runaway loop — each connect event triggers an SLM call, which is itself a
    // connect, ad infinitum (observed live: 150k+ self-events in ~20s). This
    // also keeps the agent from polluting its own telemetry.
    if event.tgid == agent_pid() {
        return;
    }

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
        .syscall_name(event.syscall_name())
        .dst_ip(dst_ip_str.clone())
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

    // Per-runtime attribution. Python uses its stashed eval-frame (no stack
    // walk). Every other runtime walks the captured userspace stack from the
    // syscall site outward and takes the FIRST frame that resolves to an
    // application package — the top frames are libc / the language runtime, not
    // the package that triggered the syscall, so per-frame we skip runtime and
    // system-library frames.
    if let Some(frame) = python::resolve_frame(event.tgid, event.py_frame_ptr) {
        let version = python::resolve_version(&frame.filename);
        builder = builder
            .language("python")
            .package_name(&frame.package_name.clone().unwrap_or_default())
            .package_version(&version)
            .function_name(&frame.function)
            .file_name(&frame.filename)
            .line_number(frame.line_number as i32);
    } else {
        'walk: for &ip in stack_ips {
            if ip == 0 {
                continue;
            }
            if let Some(frame) = nodejs::resolve_frame(event.tgid, ip) {
                if !frame.package_name.is_empty() {
                    builder = builder
                        .language("nodejs")
                        .package_name(&frame.package_name)
                        .function_name(&frame.function)
                        .file_name(&frame.filename);
                    break 'walk;
                }
            }
            if let Some(frame) = golang::resolve_frame(event.tgid, ip) {
                let pkg = golang::extract_go_package(&frame.function).unwrap_or_default();
                if !pkg.is_empty() && !is_go_runtime_package(&pkg) {
                    builder = builder
                        .language("go")
                        .package_name(&pkg)
                        .function_name(&frame.function)
                        .file_name(&frame.binary_path);
                    break 'walk;
                }
            }
            if let Some(frame) = jvm::resolve_frame(event.tgid, ip) {
                if !frame.package_name.is_empty() && !frame.package_name.starts_with("java.") {
                    builder = builder
                        .language("jvm")
                        .package_name(&frame.package_name)
                        .function_name(&frame.method_name)
                        .file_name(&frame.jar_path);
                    break 'walk;
                }
            }
            if let Some(frame) = native::resolve_ip(event.tgid, ip) {
                if !frame.build_id.is_empty() && !is_system_library(&frame.binary_path) {
                    builder = builder
                        .language("native")
                        .package_name(&frame.build_id)
                        .function_name(&frame.function_name)
                        .file_name(&frame.binary_path);
                    break 'walk;
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // Tier-1 SLM advisory classification (fail-open).
    // -----------------------------------------------------------------
    let mut slm_score = 0.0f64;
    if let Some(client) = slm_client {
        let features = slm::SlmFeatures {
            freshness_days: 0, // TODO: derived from package metadata when AST engine feeds it
            struct_hash: String::new(),
            dst_class: slm::dst_class_from_ip(&dst_ip_str),
            syscall_trigram: "tcp-connect".to_string(),
        };
        match client.classify(&features).await {
            Ok(verdict) => {
                slm_score = verdict.score;
                info!(
                    score = verdict.score,
                    label = %verdict.label,
                    latency_ms = verdict.latency_ms,
                    "slm advisory verdict"
                );
            }
            Err(e) => {
                warn!(error = %e, "slm classification failed — failing open");
            }
        }
    }

    // -----------------------------------------------------------------
    // Policy evaluation (deterministic gate).
    // -----------------------------------------------------------------
    let dst_ip_addr: std::net::Ipv4Addr = match dst_ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => std::net::Ipv4Addr::new(0, 0, 0, 0),
    };
    let policy_verdict = policy_map.evaluate(event.tgid, dst_ip_addr, dst_port_host);

    // PRD: SLM is advisory only.  If score > 0.9 AND a deterministic
    // policy already says DENY, we escalate the enforcement_action.
    // Pure ML inference never gates a block on its own.
    if slm_score > 0.9 && policy_verdict == EnforceVerdict::Deny {
        event.enforcement_action = EnforceVerdict::Deny as u8;
        info!(
            score = slm_score,
            "slm advisory escalation: setting enforcement_action = DENY"
        );
    }

    builder = builder.enforcement_action(event.enforcement_action);

    let evt = builder.build();
    if let Err(e) = pipeline.submit_event(evt).await {
        warn!(error = %e, "failed to submit event");
    }
}
