//! Pod / container context resolution for a given PID.
//!
//! Sources, in priority order:
//! 1. `/proc/<pid>/cgroup` — extract Kubernetes pod UID + container ID
//!    from the various cgroup path conventions (cgroup v1, cgroup v2,
//!    containerd, cri-o, docker).
//! 2. `/var/lib/kubelet/pods/<uid>/etc-hosts` — read pod name +
//!    namespace from the etc-hosts file written by the kubelet.
//! 3. Optional in-memory cache (NodePodsCache) populated by a Watch on
//!    the kubelet read-only port (:10255) — keyed by pod UID.
//! 4. Fallback: `/proc/<pid>/comm` — gives a usable "service name" in
//!    plain non-Kubernetes environments.
//!
//! Results are cached `(pid -> PodMeta)` with a 60s TTL.  The
//! `task_exit` tracepoint in the BPF program invalidates entries via
//! `invalidate_pid`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, trace, warn};

/// Pod metadata for a single PID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PodMeta {
    pub pod_name: String,
    pub namespace: String,
    pub container_id: String,
    pub uid: String,
    /// Fallback service name when not running inside Kubernetes
    /// (derived from `/proc/<pid>/comm`).
    pub service_name: String,
}

impl PodMeta {
    pub fn is_kubernetes(&self) -> bool {
        !self.uid.is_empty()
    }
}

/// Cache entry — value plus insertion timestamp for TTL eviction.
#[derive(Debug, Clone)]
struct CacheEntry {
    meta: PodMeta,
    inserted: Instant,
}

/// Cache for `(pid -> PodMeta)` with a 60-second TTL.
///
/// Cheaply cloneable handles share the same backing store.
#[derive(Debug, Clone, Default)]
pub struct PodContextCache {
    inner: Arc<RwLock<HashMap<u32, CacheEntry>>>,
    /// Optional in-memory directory of pods running on this node,
    /// keyed by pod UID — populated by the kubelet watcher.
    pods_by_uid: Arc<RwLock<HashMap<String, PodIdentity>>>,
    ttl: Duration,
}

/// Minimal pod identity surface published by the kubelet watcher.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodIdentity {
    pub name: String,
    pub namespace: String,
}

impl PodContextCache {
    /// Build a cache with the default 60-second TTL.
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(60))
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            pods_by_uid: Arc::new(RwLock::new(HashMap::new())),
            ttl,
        }
    }

    /// Publish/replace the pod directory used to resolve UID → (name, ns).
    /// Called by the kubelet watcher.
    pub fn set_pods(&self, pods: HashMap<String, PodIdentity>) {
        match self.pods_by_uid.write() {
            Ok(mut g) => *g = pods,
            Err(e) => warn!(error = ?e, "pods_by_uid lock poisoned"),
        }
    }

    /// Invalidate a single PID — invoked from the `task_exit` tracepoint
    /// path so a recycled PID does not return stale metadata.
    pub fn invalidate_pid(&self, pid: u32) {
        if let Ok(mut g) = self.inner.write() {
            g.remove(&pid);
        }
    }

    /// Resolve metadata for `pid`, consulting the cache first and then
    /// `/proc/<pid>/cgroup` + kubelet directory + `/proc/<pid>/comm`.
    pub fn resolve(&self, pid: u32) -> Option<PodMeta> {
        if let Some(hit) = self.cache_get(pid) {
            trace!(pid, "pod-context cache hit");
            return Some(hit);
        }
        let meta = self.resolve_uncached(pid)?;
        self.cache_put(pid, meta.clone());
        Some(meta)
    }

    fn cache_get(&self, pid: u32) -> Option<PodMeta> {
        let guard = self.inner.read().ok()?;
        let entry = guard.get(&pid)?;
        if entry.inserted.elapsed() < self.ttl {
            Some(entry.meta.clone())
        } else {
            None
        }
    }

    fn cache_put(&self, pid: u32, meta: PodMeta) {
        if let Ok(mut g) = self.inner.write() {
            g.insert(
                pid,
                CacheEntry {
                    meta,
                    inserted: Instant::now(),
                },
            );
        }
    }

    fn resolve_uncached(&self, pid: u32) -> Option<PodMeta> {
        let cgroup_path = format!("/proc/{}/cgroup", pid);
        let content = std::fs::read_to_string(&cgroup_path).ok()?;
        let mut meta = parse_cgroup(&content).unwrap_or_default();

        // Augment with pod name/namespace from the kubelet watcher.
        if !meta.uid.is_empty() {
            if let Ok(map) = self.pods_by_uid.read() {
                if let Some(ident) = map.get(&meta.uid) {
                    meta.pod_name = ident.name.clone();
                    meta.namespace = ident.namespace.clone();
                }
            }
            // Fall back to reading etc-hosts on disk if the watcher is
            // not populated yet.
            if meta.pod_name.is_empty() {
                if let Some((name, ns)) = read_kubelet_etc_hosts(&meta.uid) {
                    meta.pod_name = name;
                    meta.namespace = ns;
                }
            }
        }

        // Always populate the comm-based service-name fallback.
        if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
            meta.service_name = comm.trim().to_string();
        }

        if meta == PodMeta::default() {
            // Nothing useful resolved.
            None
        } else {
            Some(meta)
        }
    }
}

/// Read `/var/lib/kubelet/pods/<uid>/etc-hosts` and try to recover the
/// pod name and namespace.  The kubelet writes a HOSTALIASES-style
/// header at the top of that file that includes the pod name.  This is
/// a best-effort fallback — it returns `None` if the file is missing
/// or unparseable.
fn read_kubelet_etc_hosts(uid: &str) -> Option<(String, String)> {
    let path = format!("/var/lib/kubelet/pods/{}/etc-hosts", uid);
    let content = std::fs::read_to_string(&path).ok()?;
    parse_etc_hosts(&content)
}

fn parse_etc_hosts(content: &str) -> Option<(String, String)> {
    // The kubelet writes a comment block of the form:
    //   # Kubernetes-managed hosts file (host network).
    //   ...
    //   <ip>   <pod_name>.<namespace>.pod.cluster.local <pod_name>
    // We look for any FQDN matching `<name>.<ns>.pod.cluster.local`.
    for line in content.lines() {
        for tok in line.split_whitespace() {
            if let Some(stripped) = tok.strip_suffix(".pod.cluster.local") {
                let mut iter = stripped.splitn(2, '.');
                let name = iter.next()?.to_string();
                let ns = iter.next()?.to_string();
                if !name.is_empty() && !ns.is_empty() {
                    return Some((name, ns));
                }
            }
        }
    }
    None
}

/// Parse the contents of a `/proc/<pid>/cgroup` file and extract a
/// best-effort `PodMeta`.  Handles the four common path conventions:
///
/// * containerd (cgroup v2)         — `kubepods.slice/kubepods-pod<UID>.slice/cri-containerd-<CID>.scope`
/// * docker (cgroup v1)              — `.../docker-<CID>.scope`
/// * cri-o (cgroup v1/v2)            — `.../crio-<CID>.scope`
/// * legacy cgroup v1 (no systemd)   — `kubepods/<qos>/pod<UID>/<CID>`
pub fn parse_cgroup(cgroup: &str) -> Option<PodMeta> {
    for line in cgroup.lines() {
        let path = line.splitn(3, ':').nth(2)?;

        let uid = extract_pod_uid(path).unwrap_or_default();
        let container_id = extract_container_id(path).unwrap_or_default();
        if uid.is_empty() && container_id.is_empty() {
            continue;
        }
        return Some(PodMeta {
            pod_name: String::new(),
            namespace: String::new(),
            container_id,
            uid,
            service_name: String::new(),
        });
    }
    None
}

/// Extract a pod UID from one of these path shapes:
///   - `kubepods-pod<UID>.slice`              (systemd cgroup v2 / containerd)
///   - `kubepods-burstable-pod<UID>.slice`    (systemd, QoS-suffixed)
///   - `kubepods/<qos>/pod<UID>`              (cgroup v1 no-systemd)
///
/// The UID may use either `-` or `_` as the dash replacement that
/// systemd writes (`abc_def` vs `abc-def`) — we normalise to `-`.
///
/// Implementation note: the substring `"pod"` appears in `"kubepods"`
/// too, so we cannot use a naive `find("pod")`.  We require `"pod"` to
/// be preceded by either start-of-string or a `-` boundary, which is
/// how systemd actually emits the slice names.
fn extract_pod_uid(path: &str) -> Option<String> {
    for part in path.split('/') {
        // systemd-style: "...-pod<UID>.slice" (or just "pod<UID>.slice")
        if let Some(rest) = part.strip_suffix(".slice") {
            if let Some(candidate) = find_uid_after_pod_marker(rest) {
                if looks_like_uid(candidate) {
                    return Some(candidate.replace('_', "-"));
                }
            }
        }
        // legacy cgroup-v1 style: "pod<UID>" as a whole segment
        if let Some(rest) = part.strip_prefix("pod") {
            if looks_like_uid(rest) {
                return Some(rest.replace('_', "-"));
            }
        }
    }
    None
}

/// Walk `s` looking for `pod` at a word boundary (start-of-string or
/// after `-`); return the slice immediately after that marker.
fn find_uid_after_pod_marker(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let boundary = i == 0 || bytes[i - 1] == b'-';
        if boundary && &bytes[i..i + 3] == b"pod" {
            return Some(&s[i + 3..]);
        }
        i += 1;
    }
    None
}

fn looks_like_uid(s: &str) -> bool {
    // UUIDv4 is 36 chars with dashes.  Kubelet may also drop the dashes
    // and / or replace them with underscores.  Accept anything that is
    // mostly hex of plausible length.
    let len = s.len();
    if !(32..=64).contains(&len) {
        return false;
    }
    s.chars().all(|c| c.is_ascii_hexdigit() || c == '-' || c == '_')
}

/// Extract the container ID from a cgroup path.  Returns the bare
/// container ID (without the `<runtime>-` prefix and without the
/// `.scope` suffix).
fn extract_container_id(path: &str) -> Option<String> {
    for part in path.split('/') {
        for prefix in ["cri-containerd-", "crio-", "docker-", "containerd-"] {
            if let Some(rest) = part.strip_prefix(prefix) {
                let id = rest.split('.').next().unwrap_or(rest);
                if !id.is_empty() {
                    return Some(id.to_string());
                }
            }
        }
        // legacy cgroup-v1: container ID is a 64-char hex segment with no prefix
        if part.len() == 64 && part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(part.to_string());
        }
    }
    None
}

/// Background polling task that keeps `cache.set_pods` fresh by
/// querying the kubelet read-only port on this node (`:10255/pods`).
///
/// Note: the kubelet read-only port is disabled on many production
/// clusters.  Operators that disable it should rely on the etc-hosts
/// fallback or pre-populate the cache via the downward API.
pub async fn run_kubelet_watcher(
    cache: PodContextCache,
    node_name: String,
    poll_interval: Duration,
) {
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct PodList {
        items: Vec<PodItem>,
    }
    #[derive(Deserialize)]
    struct PodItem {
        metadata: PodMetadata,
    }
    #[derive(Deserialize)]
    struct PodMetadata {
        name: String,
        namespace: String,
        uid: String,
    }

    let endpoint = format!("http://{}:10255/pods", node_name);
    debug!(%endpoint, "starting kubelet watcher");
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "failed to build kubelet HTTP client; pod watcher disabled");
            return;
        }
    };

    loop {
        match client.get(&endpoint).send().await {
            Ok(resp) => match resp.json::<PodList>().await {
                Ok(list) => {
                    let mut by_uid = HashMap::with_capacity(list.items.len());
                    for p in list.items {
                        by_uid.insert(
                            p.metadata.uid,
                            PodIdentity {
                                name: p.metadata.name,
                                namespace: p.metadata.namespace,
                            },
                        );
                    }
                    cache.set_pods(by_uid);
                }
                Err(e) => warn!(error = %e, "kubelet pod-list decode failed"),
            },
            Err(e) => debug!(error = %e, "kubelet watcher poll failed"),
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// Compatibility shim — older call-sites used `pid_to_pod_meta`.
pub fn pid_to_pod_meta(pid: u32) -> Option<PodMeta> {
    PodContextCache::new().resolve(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_v2_containerd() {
        // Modern systemd-driven containerd layout.
        let sample = "0::/kubepods.slice/kubepods-burstable.slice/\
kubepods-burstable-pod1234abcd_5678_90ef_1234_567890abcdef.slice/\
cri-containerd-a1b2c3d4e5f60718293a4b5c6d7e8f9012345678901234567890abcdef012345.scope";
        let meta = parse_cgroup(sample).expect("must parse");
        assert_eq!(
            meta.uid,
            "1234abcd-5678-90ef-1234-567890abcdef",
            "underscores in systemd uid must be normalised to dashes"
        );
        assert_eq!(
            meta.container_id,
            "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678901234567890abcdef012345"
        );
    }

    #[test]
    fn cgroup_v1_docker() {
        let sample = "12:devices:/kubepods.slice/kubepods-burstable.slice/\
kubepods-burstable-podDEADBEEFDEADBEEFDEADBEEFDEADBEEF.slice/docker-abc123def456.scope";
        let meta = parse_cgroup(sample).expect("must parse");
        assert_eq!(meta.container_id, "abc123def456");
        assert_eq!(meta.uid, "DEADBEEFDEADBEEFDEADBEEFDEADBEEF");
    }

    #[test]
    fn cgroup_v1_no_systemd_legacy() {
        // Old cgroup-v1 with no systemd slice naming.
        let sample =
            "11:cpu:/kubepods/burstable/pod00112233445566778899aabbccddeeff/\
abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let meta = parse_cgroup(sample).expect("must parse");
        assert_eq!(meta.uid, "00112233445566778899aabbccddeeff");
        assert_eq!(
            meta.container_id,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        );
    }

    #[test]
    fn cgroup_crio() {
        let sample = "0::/kubepods.slice/kubepods-podAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.slice/\
crio-9988776655443322110099887766554433221100998877665544332211009988.scope";
        let meta = parse_cgroup(sample).expect("must parse");
        assert_eq!(meta.uid, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(
            meta.container_id,
            "9988776655443322110099887766554433221100998877665544332211009988"
        );
    }

    #[test]
    fn cgroup_no_pod_returns_none() {
        let sample = "0::/system.slice/sshd.service";
        assert!(parse_cgroup(sample).is_none());
    }

    #[test]
    fn cache_ttl_eviction() {
        let cache = PodContextCache::with_ttl(Duration::from_millis(10));
        let pid = 0xC0FFEEu32; // synthetic; resolve will return None (no /proc entry)
                                // We exercise the cache primitives directly.
        let meta = PodMeta {
            pod_name: "x".into(),
            namespace: "y".into(),
            container_id: "z".into(),
            uid: "w".into(),
            service_name: "svc".into(),
        };
        cache.cache_put(pid, meta.clone());
        assert_eq!(cache.cache_get(pid), Some(meta));
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(cache.cache_get(pid), None, "TTL must evict");
    }

    #[test]
    fn invalidate_pid_drops_entry() {
        let cache = PodContextCache::new();
        let pid = 999_999u32;
        let meta = PodMeta {
            pod_name: "p".into(),
            ..PodMeta::default()
        };
        cache.cache_put(pid, meta);
        assert!(cache.cache_get(pid).is_some());
        cache.invalidate_pid(pid);
        assert!(cache.cache_get(pid).is_none());
    }

    #[test]
    fn etc_hosts_parses_pod_fqdn() {
        let sample = "# Kubernetes-managed hosts file (pod network).\n\
10.0.0.5\tmy-pod.production.pod.cluster.local\tmy-pod\n";
        let (name, ns) = parse_etc_hosts(sample).expect("must parse");
        assert_eq!(name, "my-pod");
        assert_eq!(ns, "production");
    }

    #[test]
    fn etc_hosts_returns_none_on_unrelated_file() {
        let sample = "127.0.0.1\tlocalhost\n";
        assert!(parse_etc_hosts(sample).is_none());
    }
}

/// Convenience global cache — used by the agent ringbuf consumer to
/// avoid threading a handle through every call.  Tests should construct
/// their own `PodContextCache` instead.
pub fn global() -> &'static PodContextCache {
    use std::sync::OnceLock;
    static GLOBAL: OnceLock<PodContextCache> = OnceLock::new();
    GLOBAL.get_or_init(PodContextCache::new)
}
