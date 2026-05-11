//! V8 / Node.js attribution.
//!
//! Strategy (PRD §2.2):
//!
//! 1. For each PID whose `/proc/<pid>/exe` resolves to a `node` binary
//!    we look for `/tmp/perf-<pid>.map` (the JIT map written by V8 when
//!    the process is started with `--perf-basic-prof` or
//!    `--perf-basic-prof-only-functions`).
//! 2. We parse the file into an interval tree: `(addr, addr+size) -> sym`.
//! 3. When a `tcp_connect` event fires for the pid, the BPF program has
//!    stashed the topmost userspace instruction pointer in a per-cpu
//!    map; in userspace we look the IP up in the interval tree and
//!    recover the V8 symbol.
//! 4. The V8 symbol embedded by `--perf-basic-prof` carries the
//!    *source file* of the JS function (e.g. `LazyCompile:*foo
//!    /app/node_modules/axios/lib/core.js:42`), so we can extract the
//!    `node_modules/<pkg>/` package name from there.
//!
//! Scoped packages (`@org/pkg`) are first-class: the parser keeps the
//! `@org/pkg` shape rather than collapsing on the first slash.
//!
//! Stack-walking on the BPF side is intentionally minimal — we read
//! `task->thread.regs.bp` (frame pointer) once, with no unrolled walk,
//! to stay verifier-safe.  Deeper walks happen here in userspace.

use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use tracing::{debug, trace};

/// A single resolved JIT frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeJSFrame {
    /// Resolved source file (when extractable from the V8 symbol).
    pub filename: String,
    /// The V8 symbol as written into the perf-map.
    pub function: String,
    pub line_number: u32,
    /// Extracted `node_modules` package name — scoped (e.g.
    /// `@aws-sdk/client-s3`) or plain (e.g. `axios`).  Empty when
    /// the frame is application code.
    pub package_name: String,
}

/// Parsed perf-map: ordered by (addr) so binary search lookup is O(log n).
#[derive(Debug, Default, Clone)]
pub struct PerfMap {
    /// Sorted `(start_addr, size, symbol)` triples.
    entries: Vec<PerfMapEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfMapEntry {
    pub addr: u64,
    pub size: u64,
    pub symbol: String,
}

impl PerfMap {
    pub fn parse(content: &str) -> Self {
        let mut entries: Vec<PerfMapEntry> = content
            .lines()
            .filter_map(parse_perf_line)
            .collect();
        entries.sort_by_key(|e| e.addr);
        Self { entries }
    }

    pub fn lookup(&self, ip: u64) -> Option<&PerfMapEntry> {
        // Binary search for the largest start_addr <= ip; then check
        // that ip falls within [start, start + size).
        let pos = self
            .entries
            .partition_point(|e| e.addr <= ip)
            .checked_sub(1)?;
        let candidate = self.entries.get(pos)?;
        if ip >= candidate.addr && ip < candidate.addr.saturating_add(candidate.size) {
            Some(candidate)
        } else {
            None
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn parse_perf_line(line: &str) -> Option<PerfMapEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut it = line.splitn(3, ' ');
    let addr = it.next()?;
    let size = it.next()?;
    let symbol = it.next()?;
    let addr = u64::from_str_radix(addr.trim_start_matches("0x"), 16).ok()?;
    let size = u64::from_str_radix(size.trim_start_matches("0x"), 16).ok()?;
    Some(PerfMapEntry {
        addr,
        size,
        symbol: symbol.to_string(),
    })
}

/// Walk a V8 perf-map symbol or a source path and pull out the
/// `node_modules` package name.  Scoped packages (`@org/pkg`) are
/// preserved as a single token.
///
/// Accepts both the raw V8 symbol (which usually has the source path
/// appended) and a bare path.
pub fn extract_node_modules_package(input: &str) -> Option<String> {
    let marker = "node_modules/";
    let idx = input.rfind(marker)?;
    let after = &input[idx + marker.len()..];
    let first = after.split(|c| c == '/' || c == ' ' || c == ':').next()?;
    if let Some(scope) = first.strip_prefix('@') {
        // Scoped — capture `@scope/name` as a whole.
        // Find the second path component after the scope.
        let rest = &after[1 + scope.len()..]; // skip "@scope"
        if let Some(after_slash) = rest.strip_prefix('/') {
            let name = after_slash
                .split(|c: char| c == '/' || c == ' ' || c == ':')
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                return Some(format!("@{}/{}", scope, name));
            }
        }
        None
    } else if !first.is_empty() {
        Some(first.to_string())
    } else {
        None
    }
}

/// Per-pid cache of parsed perf-maps so we don't re-read them on every
/// event.  V8 *appends* to the file as it JITs new code, so we keep a
/// `mtime` and re-read when it changes.
#[derive(Debug, Default)]
pub struct PerfMapCache {
    inner: RwLock<HashMap<u32, CachedMap>>,
}

#[derive(Debug, Clone)]
struct CachedMap {
    map: PerfMap,
    mtime_secs: u64,
}

impl PerfMapCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, pid: u32, ip: u64) -> Option<NodeJSFrame> {
        let needs_refresh = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(&pid).map(|c| (c.mtime_secs, c.map.clone())))
            .map(|(mt, m)| (mt, m));
        let map = if let Some((mtime, cached)) = needs_refresh {
            // Re-read if the file mtime moved.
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
        let (filename, function) = split_v8_symbol(&entry.symbol);
        let package_name = extract_node_modules_package(&entry.symbol).unwrap_or_default();
        Some(NodeJSFrame {
            filename,
            function,
            line_number: 0,
            package_name,
        })
    }

    fn refresh(&self, pid: u32) -> PerfMap {
        let map = read_perf_map_raw(pid).unwrap_or_default();
        let mtime = perf_map_mtime(pid).unwrap_or(0);
        let parsed = PerfMap::parse(&map);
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

/// Split a V8-style perf-map symbol into `(filename, function)`.
///
/// V8 writes things like:
///   `LazyCompile:*foo /app/node_modules/axios/lib/core.js:42:7`
///   `RegExp:[abc]`
///   `Builtin:Print`
fn split_v8_symbol(sym: &str) -> (String, String) {
    if let Some((head, tail)) = sym.rsplit_once(' ') {
        // tail typically looks like `/path/to/file.js:LINE[:COL]`.
        let filename = tail.split(':').next().unwrap_or(tail).to_string();
        (filename, head.to_string())
    } else {
        (String::new(), sym.to_string())
    }
}

/// Detect whether `path` is a Node.js binary, based on the leaf name.
pub fn is_node_binary(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("node") | Some("nodejs")
    )
}

/// Read the perf-map for `pid` and return a flat `addr -> symbol` map.
/// Kept for backward-compat with the existing test harness.
pub fn read_perf_map(pid: u32) -> Option<HashMap<u64, String>> {
    let content = read_perf_map_raw(pid)?;
    let parsed = PerfMap::parse(&content);
    let mut out = HashMap::with_capacity(parsed.entries.len());
    for e in parsed.entries {
        out.insert(e.addr, e.symbol);
    }
    Some(out)
}

/// Public resolution entrypoint used by the agent ringbuf consumer.
pub fn resolve_frame(pid: u32, ip: u64) -> Option<NodeJSFrame> {
    if ip == 0 {
        trace!(pid, "nodejs: ip=0, no frame to resolve");
        return None;
    }
    static CACHE: once_cell::sync::Lazy<PerfMapCache> =
        once_cell::sync::Lazy::new(PerfMapCache::new);
    CACHE.lookup(pid, ip)
}

/// Find all Node processes on the host, returning their PIDs.  Used by
/// the agent's per-binary uprobe attach loop.
pub fn discover_node_pids() -> Vec<u32> {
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
        if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
            if is_node_binary(&exe) {
                pids.push(pid);
            }
        }
    }
    pids.sort();
    pids.dedup();
    debug!(count = pids.len(), "discovered node processes");
    pids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_line() {
        let e = parse_perf_line("7f8a1b2c3d4e 40 LazyCompile:*foo /app/index.js:10:5").unwrap();
        assert_eq!(e.addr, 0x7f8a1b2c3d4e);
        assert_eq!(e.size, 0x40);
        assert!(e.symbol.starts_with("LazyCompile:*foo"));
    }

    #[test]
    fn parse_handles_0x_prefix_and_blanks() {
        let content = "\n# header\n0x1000 0x10 alpha\n2000 20 beta\n";
        let map = PerfMap::parse(content);
        assert_eq!(map.len(), 2);
        let e = map.lookup(0x1005).unwrap();
        assert_eq!(e.symbol, "alpha");
    }

    #[test]
    fn lookup_outside_interval_returns_none() {
        let map = PerfMap::parse("1000 10 alpha\n2000 10 beta\n");
        assert!(map.lookup(0xFFF).is_none());
        assert!(map.lookup(0x1010).is_none(), "exactly end is excluded");
        assert!(map.lookup(0x2009).is_some());
    }

    #[test]
    fn extract_plain_node_modules_pkg() {
        let sym =
            "LazyCompile:*request /app/node_modules/axios/lib/core/Axios.js:42:7";
        assert_eq!(extract_node_modules_package(sym), Some("axios".into()));
    }

    #[test]
    fn extract_scoped_node_modules_pkg() {
        let sym = "LazyCompile:*send /srv/node_modules/@aws-sdk/client-s3/dist-cjs/index.js:11:1";
        assert_eq!(
            extract_node_modules_package(sym),
            Some("@aws-sdk/client-s3".into())
        );
    }

    #[test]
    fn extract_finds_last_node_modules() {
        // Nested node_modules — the deepest occurrence is the one that
        // actually owns the file.
        let sym = "x /app/node_modules/foo/node_modules/bar/index.js";
        assert_eq!(extract_node_modules_package(sym), Some("bar".into()));
    }

    #[test]
    fn extract_app_code_returns_none() {
        let sym = "LazyCompile:*main /app/src/server.js:1:1";
        assert!(extract_node_modules_package(sym).is_none());
    }

    #[test]
    fn split_v8_symbol_returns_file_and_func() {
        let (f, fun) = split_v8_symbol("LazyCompile:*foo /app/index.js:10:5");
        assert_eq!(f, "/app/index.js");
        assert!(fun.contains("LazyCompile:*foo"));
    }

    #[test]
    fn is_node_binary_matches() {
        assert!(is_node_binary(Path::new("/usr/local/bin/node")));
        assert!(is_node_binary(Path::new("/usr/bin/nodejs")));
        assert!(!is_node_binary(Path::new("/usr/bin/python3")));
    }

    #[test]
    fn read_perf_map_round_trip() {
        // Use a unique synthetic pid to avoid stomping on a real
        // /tmp/perf-<pid>.map file.
        let pid = 9_999_999u32;
        let path = format!("/tmp/perf-{}.map", pid);
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "7f8a1b2c3d4e 40 alpha\n").unwrap();
        let map = read_perf_map(pid).unwrap();
        assert!(map.contains_key(&0x7f8a1b2c3d4e));
        std::fs::remove_file(&path).unwrap();
    }
}
