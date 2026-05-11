//! JVM runtime attribution.
//!
//! Strategy (PRD §2.2 "JVM support"):
//!
//! 1. Discover Java processes by scanning `/proc` — we check both the
//!    `comm` file (looking for "java") and the `cmdline` file (looking
//!    for `-jar` or `-cp`/`-classpath`).
//! 2. For each discovered PID we look for `/tmp/perf-<pid>.map` produced
//!    either by async-profiler or by our bundled JVMTI agent.
//! 3. We parse the perf-map into the same interval tree used for V8
//!    (`nodejs::PerfMap`) because the textual format is identical:
//!    `addr size symbol`.
//! 4. When a `tcp_connect` event carries a non-zero `user_ip`, we look
//!    the IP up in the cached perf-map and parse the JVM symbol into a
//!    structured `JvmFrameInfo`.
//! 5. If no perf-map exists we fall back to scanning `/proc/<pid>/maps`
//!    for mapped `.jar` files and report the first match as the
//!    `jar_path`.
//!
//! macOS / non-Linux hosts: every `/proc`-touching function returns an
//! empty result gracefully so the agent compiles in observation-only
//! mode.

use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use tracing::{debug, trace};

/// Resolved JVM frame for a single event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JvmFrameInfo {
    /// Fully-qualified class name, e.g. `java.lang.String`.
    pub class_name: String,
    /// Method name without descriptor, e.g. `hashCode`.
    pub method_name: String,
    /// Java package extracted from the class name, e.g. `java.lang`.
    pub package_name: String,
    /// When the perf-map is unavailable, the first `.jar` path found in
    /// `/proc/<pid>/maps`.
    pub jar_path: String,
}

/// Per-pid cache of parsed JVM perf-maps.
#[derive(Debug, Default)]
pub struct JvmPerfMapCache {
    inner: RwLock<HashMap<u32, CachedMap>>,
}

#[derive(Debug, Clone)]
struct CachedMap {
    map: crate::nodejs::PerfMap,
    mtime_secs: u64,
}

impl JvmPerfMapCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, pid: u32, ip: u64) -> Option<JvmFrameInfo> {
        let needs_refresh = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(&pid).map(|c| (c.mtime_secs, c.map.clone())))
            .map(|(mt, m)| (mt, m));
        let map = if let Some((mtime, cached)) = needs_refresh {
            let fresh_mtime = perf_map_mtime(pid).unwrap_or(mtime);
            if fresh_mtime != mtime {
                self.refresh(pid)
            } else {
                cached
            }
        } else {
            self.refresh(pid)
        };
        let entry = map.lookup(ip)?;
        let frame = parse_jvm_symbol(&entry.symbol);
        Some(frame)
    }

    fn refresh(&self, pid: u32) -> crate::nodejs::PerfMap {
        let raw = read_perf_map_raw(pid).unwrap_or_default();
        let mtime = perf_map_mtime(pid).unwrap_or(0);
        let parsed = crate::nodejs::PerfMap::parse(&raw);
        if let Ok(mut g) = self.inner.write() {
            g.insert(
                pid,
                CachedMap {
                    map: parsed.clone(),
                    mtime_secs: mtime,
                },
            );
        }
        parsed
    }

    pub fn forget(&self, pid: u32) {
        if let Ok(mut g) = self.inner.write() {
            g.remove(&pid);
        }
    }
}

fn perf_map_mtime(pid: u32) -> Option<u64> {
    let path = format!("/tmp/perf-{}.map", pid);
    let md = std::fs::metadata(&path).ok()?;
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn read_perf_map_raw(pid: u32) -> Option<String> {
    let path = format!("/tmp/perf-{}.map", pid);
    std::fs::read_to_string(&path).ok()
}

/// Parse a JVM-style perf-map symbol.
///
/// We expect symbols written by our JVMTI agent to look like:
///   `java/lang/String.hashCode`
///   `com/example/MyService.handleRequest`
///
/// The class part uses `/` as the package separator (JNI signature
/// style) and `.` separates the class from the method.  If a method
/// descriptor is present (e.g. `hashCode()I`) it is stripped.
pub fn parse_jvm_symbol(symbol: &str) -> JvmFrameInfo {
    let symbol = symbol.trim();
    let (class_part, method_part) = match symbol.rfind('.') {
        Some(idx) => (&symbol[..idx], &symbol[idx + 1..]),
        None => (symbol, ""),
    };
    // Strip method descriptor if present, e.g. "hashCode()I" → "hashCode"
    let method_name = method_part
        .split('(')
        .next()
        .unwrap_or(method_part)
        .to_string();
    let class_name = class_part.replace('/', ".");
    let package_name = class_name
        .rfind('.')
        .map(|idx| class_name[..idx].to_string())
        .unwrap_or_default();
    JvmFrameInfo {
        class_name,
        method_name,
        package_name,
        jar_path: String::new(),
    }
}

/// Scan `/proc/<pid>/maps` for mapped `.jar` files and return the first
/// path found.
#[cfg(target_os = "linux")]
fn fallback_jar_from_maps(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/maps", pid);
    let content = std::fs::read_to_string(&path).ok()?;
    for line in content.lines() {
        // Lines look like:
        // 7f8a1b2c3000-7f8a1b2c4000 r--p 00000000 00:00 0 /path/to/lib.jar
        let Some(mapping) = line.splitn(6, ' ').nth(5) else {
            continue;
        };
        let mapping = mapping.trim();
        if mapping.ends_with(".jar") {
            return Some(mapping.to_string());
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn fallback_jar_from_maps(_pid: u32) -> Option<String> {
    None
}

/// Detect whether `path` is a Java binary, based on the leaf name.
pub fn is_java_binary(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("java") | Some("java_wrapper")
    )
}

/// Inspect every PID in `/proc` and return those that look like a JVM.
///
/// We use three heuristics:
/// 1. `/proc/<pid>/comm` contains "java".
/// 2. `/proc/<pid>/cmdline` contains `-jar`, `-cp`, or `-classpath`.
/// 3. `/proc/<pid>/exe` resolves to a binary named "java".
pub fn discover_jvm_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return pids,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = match name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid = match s.parse::<u32>() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if is_jvm_process(pid) {
            pids.push(pid);
        }
    }
    pids.sort();
    pids.dedup();
    debug!(count = pids.len(), "discovered jvm processes");
    pids
}

fn is_jvm_process(pid: u32) -> bool {
    // Heuristic 1: comm == "java"
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        if comm.trim() == "java" {
            return true;
        }
    }
    // Heuristic 2: cmdline contains -jar / -cp / -classpath
    if let Ok(cmdline) = std::fs::read_to_string(format!("/proc/{}/cmdline", pid)) {
        let decoded = cmdline.replace('\0', " ");
        if decoded.contains("-jar")
            || decoded.contains("-cp ")
            || decoded.contains("-classpath ")
        {
            return true;
        }
    }
    // Heuristic 3: exe resolves to a binary named "java"
    if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        if is_java_binary(&exe) {
            return true;
        }
    }
    false
}

/// Public resolution entrypoint used by the agent ringbuf consumer.
pub fn resolve_frame(pid: u32, ip: u64) -> Option<JvmFrameInfo> {
    if ip == 0 {
        trace!(pid, "jvm: ip=0, no frame to resolve");
        return None;
    }
    static CACHE: once_cell::sync::Lazy<JvmPerfMapCache> =
        once_cell::sync::Lazy::new(JvmPerfMapCache::new);
    if let Some(frame) = CACHE.lookup(pid, ip) {
        return Some(frame);
    }
    // Fallback: no perf-map → try /proc/<pid>/maps for a jar.
    if let Some(jar) = fallback_jar_from_maps(pid) {
        return Some(JvmFrameInfo {
            jar_path: jar,
            ..Default::default()
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_jvm_symbol() {
        let f = parse_jvm_symbol("java/lang/String.hashCode");
        assert_eq!(f.class_name, "java.lang.String");
        assert_eq!(f.method_name, "hashCode");
        assert_eq!(f.package_name, "java.lang");
    }

    #[test]
    fn parse_nested_package() {
        let f = parse_jvm_symbol("com/example/app/service/UserService.findById");
        assert_eq!(f.class_name, "com.example.app.service.UserService");
        assert_eq!(f.method_name, "findById");
        assert_eq!(f.package_name, "com.example.app.service");
    }

    #[test]
    fn parse_symbol_with_descriptor() {
        let f = parse_jvm_symbol("java/lang/String.hashCode()I");
        assert_eq!(f.class_name, "java.lang.String");
        assert_eq!(f.method_name, "hashCode");
    }

    #[test]
    fn parse_no_method() {
        let f = parse_jvm_symbol("org/example/Utils");
        assert_eq!(f.class_name, "org.example.Utils");
        assert_eq!(f.method_name, "");
        assert_eq!(f.package_name, "org.example");
    }

    #[test]
    fn is_java_binary_matches() {
        assert!(is_java_binary(Path::new("/usr/bin/java")));
        assert!(!is_java_binary(Path::new("/usr/bin/python3")));
        assert!(!is_java_binary(Path::new("/usr/local/bin/node")));
    }

    #[test]
    fn resolve_frame_zero_returns_none() {
        assert!(resolve_frame(1, 0).is_none());
    }

    #[test]
    fn cache_forget_drops_entry() {
        let cache = JvmPerfMapCache::new();
        // Initially empty.
        assert!(cache.inner.read().unwrap().is_empty());
        // Force a refresh on a non-existent pid (creates an empty entry).
        let _ = cache.refresh(99_999_999);
        assert!(!cache.inner.read().unwrap().is_empty());
        cache.forget(99_999_999);
        assert!(cache.inner.read().unwrap().is_empty());
    }
}
