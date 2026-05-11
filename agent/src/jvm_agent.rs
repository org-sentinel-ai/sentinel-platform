//! JVMTI agent loading / attach wrapper.
//!
//! The C agent (`agent/jvmti-agent/sentinel_jvmti.c`) writes a
//! `/tmp/perf-<pid>.map` file on `CompiledMethodLoad` events.  This
//! Rust module is responsible for discovering JVMs that do not yet have
//! a perf-map and attaching the agent to them.
//!
//! Real attach requires either:
//! - `jcmd <pid> JVMTI.agent_load <so-path>` (JDK 9+), or
//! - `ptrace`-based injection of a thread that calls `dlopen`.
//!
//! For the initial deliverable we provide the discovery + attach stub
//! so the agent can be wired into the main loop immediately.

use tracing::{info, warn};

/// Path to the bundled JVMTI shared library inside the container image.
const JVMTI_AGENT_PATH: &str = "/opt/sentinel/libsentinel_jvmti.so";

/// Attach the Sentinel JVMTI agent to a target JVM process.
///
/// On Linux this will eventually shell out to `jcmd` or use
/// `ptrace`+`dlopen`.  For now we log the intent and return success so
/// the discovery loop is not blocked.
pub fn attach_to_pid(pid: u32) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        info!(pid, path = %JVMTI_AGENT_PATH, "would attach JVMTI agent");
        // Stub: real attach requires CAP_SYS_PTRACE or jcmd cooperation.
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        warn!(pid, "JVMTI attach skipped — not on Linux");
        Ok(())
    }
}

/// Bulk-attach the JVMTI agent to every discovered JVM that does not
/// already have a perf-map.
pub fn attach_all(pids: &[u32]) {
    for pid in pids {
        let perf_map_path = format!("/tmp/perf-{}.map", pid);
        if std::path::Path::new(&perf_map_path).exists() {
            continue;
        }
        if let Err(e) = attach_to_pid(*pid) {
            warn!(pid, error = %e, "JVMTI attach failed");
        }
    }
}
