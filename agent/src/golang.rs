//! Go runtime attribution.
//!
//! Strategy (PRD §2.2):
//!
//! 1. Detect Go binaries by scanning `/proc` for PIDs whose `comm` or
//!    `exe` suggests a Go runtime.  We parse the ELF header for the
//!    `.go.buildinfo` section as the definitive signal.
//! 2. Userspace resolves goroutine frames via `/tmp/perf-<pid>.map`
//!    (same format as V8) or by walking `/proc/<pid>/maps` and doing
//!    ELF symbol table lookup.
//! 3. Future BPF side will attach a uprobe to `runtime.casgstatus` and
//!    read `g->stktopsp` and `g->goid` via BTF offsets.  This module
//!    provides the userspace half and the ABI constants.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use tracing::{debug, trace};

/// Resolved goroutine metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoroutineInfo {
    pub goid: u64,
    pub stack_top: u64,
    pub package_name: String,
    pub function: String,
}

/// Resolved frame from a Go binary or perf-map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameInfo {
    pub binary_path: String,
    pub function: String,
    pub offset: u64,
}

// ---------------------------------------------------------------------
// BPF-side ABI constants (stub — actual BPF program deferred).
// ---------------------------------------------------------------------

/// Default offset of `runtime.g.goid` on go1.20+ linux/amd64.
/// Discovered via `dlv` or `objdump -t` on the runtime binary.
pub const GO_GOID_OFFSET: usize = 152;

/// Default offset of `runtime.g.stktopsp` on go1.20+ linux/amd64.
pub const GO_STKTOPSP_OFFSET: usize = 56;

/// Ringbuf event that the BPF side will push when a Go uprobe fires.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct GoFrameEvent {
    pub pid: u32,
    pub tgid: u32,
    pub goid: u64,
    pub stack_top: u64,
    pub timestamp_ns: u64,
}

// ---------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------

/// Heuristic — is `path` a Go binary?
///
/// We first check the leaf name, then parse the ELF for the
/// `.go.buildinfo` section.  This is sufficient because Go binaries
/// are statically linked and always contain that section.
pub fn is_go_binary(path: &Path) -> bool {
    let name = match path.file_name().and_then(|s| s.to_str()) {
        Some(n) => n,
        None => return false,
    };

    if name == "go"
        || name.starts_with("go-")
        || name.ends_with("-go")
        || name.contains("-go-")
        || name.contains(".go.")
    {
        return true;
    }

    if let Ok(data) = std::fs::read(path) {
        if let Ok(elf) = goblin::elf::Elf::parse(&data) {
            for sh in &elf.section_headers {
                if let Some(sec_name) = elf.shdr_strtab.get_at(sh.sh_name) {
                    if sec_name == ".go.buildinfo" {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Scan `proc_dir` for PIDs that appear to be running Go code.
///
/// Public so integration tests can point it at a mock `/proc`.
pub fn discover_go_pids_in_dir(proc_dir: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    let entries = match std::fs::read_dir(proc_dir) {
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

        let pid_dir = proc_dir.join(s);
        let exe = pid_dir.join("exe");
        if let Ok(exe_path) = std::fs::read_link(&exe) {
            if is_go_binary(&exe_path) {
                pids.push(pid);
                continue;
            }
        }

        let comm = pid_dir.join("comm");
        if let Ok(comm_str) = std::fs::read_to_string(&comm) {
            if comm_str.to_lowercase().contains("go") {
                pids.push(pid);
            }
        }
    }

    pids.sort();
    pids.dedup();
    debug!(count = pids.len(), "discovered go processes");
    pids
}

/// Convenience wrapper that scans the live `/proc`.
pub fn discover_go_pids() -> Vec<u32> {
    discover_go_pids_in_dir(Path::new("/proc"))
}

// ---------------------------------------------------------------------
// Symbol resolution — perf-map + ELF fallback
// ---------------------------------------------------------------------

/// Per-pid cache of parsed Go perf-maps.  The format is identical to
/// V8's `--perf-basic-prof` output, so we reuse `PerfMap`.
#[derive(Debug, Default)]
pub struct GoSymbolCache {
    inner: RwLock<HashMap<u32, CachedGoMap>>,
}

#[derive(Debug, Clone)]
struct CachedGoMap {
    map: crate::perf_map::PerfMap,
    mtime_secs: u64,
}

impl GoSymbolCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, pid: u32, ip: u64) -> Option<FrameInfo> {
        let cached = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(&pid).map(|c| (c.mtime_secs, c.map.clone())))
            .map(|(mt, m)| (mt, m));

        let map = if let Some((mtime, map)) = cached {
            let fresh_mtime = go_perf_map_mtime(pid).unwrap_or(mtime);
            if fresh_mtime != mtime {
                self.refresh(pid).unwrap_or(map)
            } else {
                map
            }
        } else {
            self.refresh(pid)?
        };

        let entry = map.lookup(ip)?;
        Some(FrameInfo {
            binary_path: String::new(),
            function: entry.symbol.clone(),
            offset: ip - entry.addr,
        })
    }

    fn refresh(&self, pid: u32) -> Option<crate::perf_map::PerfMap> {
        let raw = read_go_perf_map_raw(pid)?;
        let mtime = go_perf_map_mtime(pid).unwrap_or(0);
        let parsed = crate::perf_map::PerfMap::parse(&raw);
        if let Ok(mut g) = self.inner.write() {
            g.insert(
                pid,
                CachedGoMap {
                    map: parsed.clone(),
                    mtime_secs: mtime,
                },
            );
        }
        Some(parsed)
    }

    pub fn forget(&self, pid: u32) {
        if let Ok(mut g) = self.inner.write() {
            g.remove(&pid);
        }
    }
}

fn go_perf_map_mtime(pid: u32) -> Option<u64> {
    let path = format!("/tmp/perf-{}.map", pid);
    let md = std::fs::metadata(&path).ok()?;
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn read_go_perf_map_raw(pid: u32) -> Option<String> {
    let path = format!("/tmp/perf-{}.map", pid);
    std::fs::read_to_string(&path).ok()
}

/// Extract the Go package name from a fully-qualified symbol.
///
/// Go symbols look like `github.com/user/repo/pkg.FuncName` or
/// `main.main`.  We return everything before the final dot.
pub fn extract_go_package(symbol: &str) -> Option<String> {
    let dot = symbol.rfind('.')?;
    let pkg = &symbol[..dot];
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

/// Userspace resolution entrypoint.
///
/// Tries the perf-map cache first, then falls back to ELF symbol-table
/// lookup via `/proc/<pid>/maps`.  Returns `None` on any error.
pub fn resolve_frame(pid: u32, ip: u64) -> Option<FrameInfo> {
    if ip == 0 {
        trace!(pid, "go: ip=0, no frame to resolve");
        return None;
    }

    static CACHE: once_cell::sync::Lazy<GoSymbolCache> =
        once_cell::sync::Lazy::new(GoSymbolCache::new);

    if let Some(frame) = CACHE.lookup(pid, ip) {
        return Some(frame);
    }

    resolve_from_elf(pid, ip)
}

fn resolve_from_elf(_pid: u32, _ip: u64) -> Option<FrameInfo> {
    #[cfg(target_os = "linux")]
    {
        let maps_path = format!("/proc/{}/maps", _pid);
        let maps = std::fs::read_to_string(&maps_path).ok()?;

        for line in maps.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 {
                continue;
            }
            let range = parts[0];
            let perms = parts[1];
            let path = parts.last().unwrap_or(&"");

            if !perms.contains('x') {
                continue;
            }

            let mut it = range.split('-');
            let start = u64::from_str_radix(it.next()?, 16).ok()?;
            let end = u64::from_str_radix(it.next()?, 16).ok()?;
            if _ip < start || _ip >= end {
                continue;
            }

            let binary_path = if path.starts_with('/') {
                PathBuf::from(path)
            } else {
                continue;
            };

            let data = std::fs::read(&binary_path).ok()?;
            let elf = goblin::elf::Elf::parse(&data).ok()?;

            // Only attribute a frame if its binary is actually a Go binary
            // (has the `.go.buildinfo` section). Without this gate, an IP inside
            // libpython / libc / any ELF with a symbol table resolves to some
            // symbol and gets mis-attributed to "go" (observed: 105 libpython
            // frames blamed on go).
            let is_go_binary = elf
                .section_headers
                .iter()
                .any(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".go.buildinfo"));
            if !is_go_binary {
                return None;
            }

            let offset = _ip - start;

            let mut best: Option<(String, u64)> = None;

            for sym in elf.syms.iter() {
                if sym.st_value <= offset && offset < sym.st_value + sym.st_size {
                    if let Some(name) = elf.strtab.get_at(sym.st_name) {
                        if best
                            .as_ref()
                            .map(|(_, addr)| sym.st_value > *addr)
                            .unwrap_or(true)
                        {
                            best = Some((name.to_string(), sym.st_value));
                        }
                    }
                }
            }

            if best.is_none() {
                for sym in elf.dynsyms.iter() {
                    if sym.st_value <= offset && offset < sym.st_value + sym.st_size {
                        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                            if best
                                .as_ref()
                                .map(|(_, addr)| sym.st_value > *addr)
                                .unwrap_or(true)
                            {
                                best = Some((name.to_string(), sym.st_value));
                            }
                        }
                    }
                }
            }

            let function = best.map(|(n, _)| n).unwrap_or_default();
            return Some(FrameInfo {
                binary_path: binary_path.to_string_lossy().to_string(),
                function,
                offset,
            });
        }

        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_go_binary_name_heuristic() {
        assert!(is_go_binary(Path::new("/usr/local/bin/go")));
        assert!(is_go_binary(Path::new("/opt/my-go-app")));
        assert!(!is_go_binary(Path::new("/usr/bin/python3")));
    }

    #[test]
    fn extract_go_package_parses_symbols() {
        assert_eq!(
            extract_go_package("github.com/aws/aws-sdk-go-v2/service/s3.GetObject"),
            Some("github.com/aws/aws-sdk-go-v2/service/s3".into())
        );
        assert_eq!(extract_go_package("main.main"), Some("main".into()));
        assert_eq!(
            extract_go_package("runtime.casgstatus"),
            Some("runtime".into())
        );
        assert_eq!(extract_go_package("NoDot"), None);
    }

    #[test]
    fn resolve_frame_zero_returns_none() {
        assert!(resolve_frame(1, 0).is_none());
    }
}
