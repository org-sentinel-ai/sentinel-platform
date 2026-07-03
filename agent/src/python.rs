//! CPython uprobe attribution.
//!
//! Strategy (matches PRD §2.2 "Polyglot Trick"):
//!
//! 1. On the BPF side we attach a uprobe to the **running** Python
//!    interpreter's `_PyEval_EvalFrameDefault` symbol.  The interpreter
//!    binary path is resolved per-pid by reading `/proc/<pid>/exe` —
//!    we do *not* hard-code `/usr/bin/python3`, because containers
//!    routinely ship their own pinned interpreter (`/usr/local/bin/python3.11`,
//!    `/opt/conda/bin/python3.11`, etc.).
//! 2. The uprobe records `(pid, frame_ptr)` into a per-cpu BPF map.
//!    Userspace later reads the `PyFrameObject` chain via `/proc/<pid>/mem`
//!    and decodes `f_code -> co_filename` (a `PyUnicode` object) with
//!    a bounded read.
//! 3. We walk the filename upward to the first `site-packages` (or
//!    `dist-packages`) ancestor and extract the package name.
//!
//! Why not read `co_filename` directly in BPF?
//!
//! - `PyUnicode` is a tagged-pointer object with a discriminator (the
//!   `kind` field of `PyASCIIObject`) and the storage may be in
//!   compact-ASCII, latin1, UCS2, or UCS4 form.  Resolving this
//!   safely under the verifier requires too many bounded branches.
//! - Doing it in userspace is GIL-safe because we are reading via
//!   `process_vm_readv` (`/proc/<pid>/mem`) — we never call into the
//!   interpreter.
//!
//! Verifier discipline: the BPF side uses `bpf_probe_read_user_str`
//! with `PATH_MAX` cap to grab a copy of the filename when offsets are
//! statically known.  Userspace handles the discriminated-union case.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use tracing::{debug, trace, warn};

/// Resolved Python frame for a single uprobe event.
#[derive(Debug, Clone, Default)]
pub struct PythonFrame {
    pub filename: String,
    pub function: String,
    pub line_number: u32,
    /// The resolved package name walking up from the filename to the
    /// nearest `site-packages` / `dist-packages` ancestor.  Empty for
    /// stdlib or application code outside a site-packages tree.
    pub package_name: Option<String>,
}

/// In-memory cache of `(pid -> InterpreterInfo)` to avoid re-walking
/// `/proc/<pid>/exe` and re-parsing the binary on every event.
#[derive(Debug, Default)]
pub struct InterpreterRegistry {
    inner: RwLock<HashMap<u32, InterpreterInfo>>,
}

#[derive(Debug, Clone)]
pub struct InterpreterInfo {
    /// Resolved path to the interpreter ELF binary, e.g.
    /// `/usr/local/bin/python3.11`.
    pub exe_path: PathBuf,
    /// True once we have successfully attached the uprobe.
    pub uprobe_attached: bool,
}

impl InterpreterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve `/proc/<pid>/exe` and decide whether the binary is a
    /// CPython interpreter.  Returns `None` if not.
    pub fn detect(&self, pid: u32) -> Option<InterpreterInfo> {
        if let Ok(map) = self.inner.read() {
            if let Some(existing) = map.get(&pid) {
                return Some(existing.clone());
            }
        }
        let exe = std::fs::read_link(format!("/proc/{}/exe", pid)).ok()?;
        if !is_python_binary(&exe) {
            return None;
        }
        let info = InterpreterInfo {
            exe_path: exe,
            uprobe_attached: false,
        };
        if let Ok(mut map) = self.inner.write() {
            map.insert(pid, info.clone());
        }
        Some(info)
    }

    /// Mark a previously-detected interpreter as attached.  Idempotent.
    pub fn mark_attached(&self, pid: u32) {
        if let Ok(mut map) = self.inner.write() {
            if let Some(info) = map.get_mut(&pid) {
                info.uprobe_attached = true;
            }
        }
    }

    /// Drop a pid from the registry — invoked from the BPF `task_exit`
    /// path to free the slot.
    pub fn forget(&self, pid: u32) {
        if let Ok(mut map) = self.inner.write() {
            map.remove(&pid);
        }
    }

    /// Group pids by interpreter path so we can attach one uprobe per
    /// unique binary rather than per-pid.
    pub fn group_by_binary(&self) -> HashMap<PathBuf, Vec<u32>> {
        let mut out: HashMap<PathBuf, Vec<u32>> = HashMap::new();
        if let Ok(map) = self.inner.read() {
            for (pid, info) in map.iter() {
                out.entry(info.exe_path.clone()).or_default().push(*pid);
            }
        }
        out
    }
}

/// Heuristic — is `path` a Python interpreter binary?
///
/// We avoid actually executing the binary (which would require it to
/// be on the agent's PATH); we look at the leaf name.  This is
/// sufficient because the kernel resolves `/proc/<pid>/exe` to the
/// exact backing file regardless of `$PATH`.
pub fn is_python_binary(path: &Path) -> bool {
    let name = match path.file_name().and_then(|s| s.to_str()) {
        Some(n) => n,
        None => return false,
    };
    // python, python3, python3.11, python-coverage, etc.  We require
    // the name to start with "python" and either end with a digit, a
    // dot, or just be "python"/"python3".
    if !name.starts_with("python") {
        return false;
    }
    if name == "python" || name == "python3" {
        return true;
    }
    // python3.11, python3.12, python3.13 etc.
    name.bytes()
        .skip("python".len())
        .all(|b| b.is_ascii_digit() || b == b'.')
}

/// Walk a filesystem path upward to find the containing package name.
///
/// Examples:
/// * `/usr/local/lib/python3.11/site-packages/requests/sessions.py`
///   → `Some("requests")`
/// * `/app/venv/lib/python3.10/site-packages/numpy/core/__init__.py`
///   → `Some("numpy")`
/// * `/app/venv/lib/python3.10/dist-packages/google/cloud/storage/__init__.py`
///   → `Some("google")` (namespace package — first level wins; the SIR
///   layer can pin the subpackage if needed)
/// * `/app/main.py` → `None`
pub fn path_to_package(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == "site-packages" || *part == "dist-packages" {
            let candidate = parts.get(i + 1)?;
            // Skip `__pycache__` and dunder leaves — they are not
            // package names.
            if candidate.starts_with('_') {
                continue;
            }
            // Strip trailing file extensions and any version suffix.
            let stripped = candidate.trim_end_matches(".py");
            if stripped.is_empty() {
                continue;
            }
            return Some(stripped.to_string());
        }
    }
    None
}

/// Given a PID and the raw `_PyInterpreterFrame *` from BPF, resolve
/// the top-of-stack Python frame.
///
/// The returned `PythonFrame` carries the resolved `package_name` (via
/// `path_to_package`).  Callers that also need the installed version
/// should call `resolve_version(&frame.filename)` which returns the
/// `Version:` from the matching `*.dist-info/METADATA`, or `""`.
///
/// Signature for callers:
/// ```ignore
/// let version = python::resolve_version(&frame.filename);
/// ```
///
/// This is the userspace half of the uprobe pipeline.  It reads target
/// memory via `/proc/<pid>/mem`.  On any error (process exited, frame
/// pointer no longer valid, etc.) the function returns `None` — the
/// caller emits an event without package attribution.
pub fn resolve_frame(pid: u32, frame_ptr: u64) -> Option<PythonFrame> {
    if frame_ptr == 0 {
        return None;
    }
    let (filename, line_number) = match read_frame_info(pid, frame_ptr) {
        Ok(fi) => fi,
        Err(e) => {
            debug!(pid, frame_ptr, error = %e, "py: failed to read frame info");
            return None;
        }
    };
    let package = path_to_package(&filename);
    debug!(pid, frame_ptr, %filename, line_number, ?package, "py: resolved frame");
    Some(PythonFrame {
        filename: filename.clone(),
        function: String::new(), // future: read co_name
        line_number,
        package_name: package,
    })
}

/// Read `co_filename` from a CPython `_PyInterpreterFrame` via
/// `/proc/<pid>/mem`.
///
/// CPython 3.11 layout (pinned CI — offsets verified empirically against a real
/// python:3.11 build via ctypes struct introspection). NOTE: the argument to
/// `_PyEval_EvalFrameDefault` is a `_PyInterpreterFrame*`, NOT a `PyFrameObject*` —
/// its `f_code` lives at +0x20 (+0x28 is `frame_obj`, which is lazily NULL for most
/// executing frames, the source of the old "null f_code" failures). `co_filename`
/// in `PyCodeObject` is at +0x70 (past the co_localsplusnames/kinds pointers).
///
/// _PyInterpreterFrame:
/// | Offset | Type            | Field         |
/// |--------|-----------------|---------------|
/// | +0x20  | `PyCodeObject*` | `f_code`      |
///
/// PyCodeObject:
/// | +0x70  | `PyObject*`     | `co_filename` |
///
/// PyASCIIObject (the `co_filename` str, 3.11 has a trailing `wstr` so payload=0x30):
/// | +0x10  | `Py_ssize_t`    | `length`      |
/// | +0x20  | `u8`            | `state`       |
/// | +0x30  | `u8[]`          | ASCII payload |
///
/// Only compact-ASCII strings are decoded; non-ASCII strings return
/// `ErrorKind::Unsupported`.  Every read is bounded (max 4096 bytes).
///
/// Reads `f_code` once, then resolves both `co_filename` (the source path)
/// and the exact executing line number (decoded from `co_linetable` +
/// `prev_instr`).  Returns `(filename, line_number)`; `line_number` is 0
/// when the line table cannot be decoded (attribution still succeeds on the
/// filename alone).
///
/// Requires `CAP_SYS_PTRACE` against the target process (granted by
/// the DaemonSet manifest).  On macOS the function returns Unsupported.
fn read_frame_info(_pid: u32, _frame_ptr: u64) -> std::io::Result<(String, u32)> {
    #[cfg(target_os = "linux")]
    {
        let mem_path = format!("/proc/{}/mem", _pid);
        let mem = std::fs::File::open(&mem_path)?;

        let read_u64 = |addr: u64| -> std::io::Result<u64> {
            let mut buf = [0u8; 8];
            mem.read_exact_at(&mut buf, addr)?;
            Ok(u64::from_le_bytes(buf))
        };

        // 1. Read f_code from _PyInterpreterFrame at offset 0x20.
        //    (0x28 is frame_obj, lazily NULL for executing frames.)
        let f_code = read_u64(_frame_ptr + 0x20)?;
        if f_code == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "null f_code",
            ));
        }

        // 2. Read co_filename from PyCodeObject at offset 0x70.
        let co_filename = read_u64(f_code + 0x70)?;
        if co_filename == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "null co_filename",
            ));
        }
        let filename = read_pyascii(&mem, co_filename)?;

        // 3. Decode the executing line from co_linetable + prev_instr. Any
        //    failure here is non-fatal — attribution still works on the path.
        let line = read_line_number(&mem, _frame_ptr, f_code).unwrap_or(0);

        Ok((filename, line))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "CPython frame resolution only supported on Linux",
        ))
    }
}

/// Decode a compact-ASCII `PyASCIIObject` at `obj_ptr` from target memory.
#[cfg(target_os = "linux")]
fn read_pyascii(mem: &std::fs::File, obj_ptr: u64) -> std::io::Result<String> {
    // PyASCIIObject: length @0x10, state @0x20, payload @0x30 (3.11 has a wstr).
    let length = {
        let mut buf = [0u8; 8];
        mem.read_exact_at(&mut buf, obj_ptr + 0x10)?;
        i64::from_le_bytes(buf)
    };
    if length < 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "negative string length",
        ));
    }
    let length = (length as usize).min(4096);

    let state = {
        let mut buf = [0u8; 1];
        mem.read_exact_at(&mut buf, obj_ptr + 0x20)?;
        buf[0]
    };
    let compact = (state & 0x20) != 0;
    let kind = (state >> 2) & 0x07; // 1 == 1-byte (latin-1/ascii)
    if !compact || kind != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "non-compact-ascii PyUnicode",
        ));
    }

    let mut payload = vec![0u8; length];
    if length > 0 {
        mem.read_exact_at(&mut payload, obj_ptr + 0x30)?;
    }
    Ok(String::from_utf8_lossy(&payload).into_owned())
}

/// Decode the exact executing line number of a CPython 3.11 frame.
///
/// Reads `prev_instr` (the current instruction pointer) from the
/// `_PyInterpreterFrame`, computes the byte offset into the code object's
/// inline bytecode (`co_code_adaptive` @ +0xb8), then walks `co_linetable`
/// (PEP 626 location table) to map that offset to a source line.
#[cfg(target_os = "linux")]
fn read_line_number(mem: &std::fs::File, frame_ptr: u64, f_code: u64) -> std::io::Result<u32> {
    let read_u64 = |addr: u64| -> std::io::Result<u64> {
        let mut buf = [0u8; 8];
        mem.read_exact_at(&mut buf, addr)?;
        Ok(u64::from_le_bytes(buf))
    };
    let read_i32 = |addr: u64| -> std::io::Result<i32> {
        let mut buf = [0u8; 4];
        mem.read_exact_at(&mut buf, addr)?;
        Ok(i32::from_le_bytes(buf))
    };

    // prev_instr @ frame+0x38 points into co_code_adaptive @ f_code+0xb8.
    let prev_instr = read_u64(frame_ptr + 0x38)?;
    let code_base = f_code + 0xb8;
    if prev_instr < code_base {
        return Ok(0);
    }
    let lasti = (prev_instr - code_base) as usize; // byte offset

    let firstlineno = read_i32(f_code + 0x48)?; // co_firstlineno
    if firstlineno < 0 {
        return Ok(0);
    }

    // co_linetable is a PyBytesObject @ f_code+0x88: size @0x10, payload @0x20.
    let linetable_obj = read_u64(f_code + 0x88)?;
    if linetable_obj == 0 {
        return Ok(0);
    }
    let lt_len = {
        let mut buf = [0u8; 8];
        mem.read_exact_at(&mut buf, linetable_obj + 0x10)?;
        i64::from_le_bytes(buf)
    };
    if lt_len <= 0 {
        return Ok(0);
    }
    let lt_len = (lt_len as usize).min(1 << 16);
    let mut linetable = vec![0u8; lt_len];
    mem.read_exact_at(&mut linetable, linetable_obj + 0x20)?;

    Ok(decode_line(&linetable, firstlineno, lasti).max(0) as u32)
}

/// Walk a CPython 3.11 `co_linetable` (PEP 626 location table) and return the
/// source line covering bytecode byte-offset `lasti`, or -1 if none.
///
/// Format (verified empirically against python:3.11): each entry begins with a
/// byte `1_CCCC_LLL` — bit 7 set, `code = (b>>3)&0xf`, `length = (b&7)+1` code
/// units (2 bytes each). The `code` selects the line delta + trailing bytes:
///   15 (NONE): no line; 14 (LONG) / 13 (NO_COLUMNS): signed-varint line delta;
///   10/11/12 (ONE_LINE0/1/2): delta = code-10, +2 column bytes;
///   0-9 (SHORT): delta 0, +1 column byte.
fn decode_line(linetable: &[u8], firstlineno: i32, lasti: usize) -> i32 {
    let b = linetable;
    let mut i = 0usize;
    let mut line = firstlineno;
    let mut addr = 0usize; // code units consumed so far

    // signed/unsigned varint readers over `b` starting at index `i`.
    fn scan_varint(b: &[u8], i: &mut usize) -> u32 {
        let mut val: u32 = 0;
        let mut shift = 0u32;
        loop {
            if *i >= b.len() {
                break;
            }
            let byte = b[*i];
            *i += 1;
            val |= ((byte & 0x3f) as u32) << shift;
            shift += 6;
            if byte & 0x40 == 0 {
                break;
            }
        }
        val
    }
    fn scan_svarint(b: &[u8], i: &mut usize) -> i32 {
        let u = scan_varint(b, i);
        if u & 1 != 0 {
            -((u >> 1) as i32)
        } else {
            (u >> 1) as i32
        }
    }

    while i < b.len() {
        let first = b[i];
        i += 1;
        let code = (first >> 3) & 0x0f;
        let length = ((first & 0x07) + 1) as usize; // code units
        let (line_delta, has_line) = match code {
            15 => (0i32, false), // NONE
            14 => {
                // LONG: signed line delta, then end-line + start-col + end-col
                let d = scan_svarint(b, &mut i);
                let _ = scan_varint(b, &mut i);
                let _ = scan_varint(b, &mut i);
                let _ = scan_varint(b, &mut i);
                (d, true)
            }
            13 => (scan_svarint(b, &mut i), true), // NO_COLUMNS
            10 | 11 | 12 => {
                i += 2; // two column bytes
                ((code as i32) - 10, true)
            }
            _ => {
                i += 1; // short form: one column byte
                (0, true)
            }
        };
        line += line_delta;
        let start = addr * 2;
        let end = (addr + length) * 2;
        if start <= lasti && lasti < end {
            return if has_line { line } else { -1 };
        }
        addr += length;
    }
    -1
}

/// Resolve the installed package version for a site-packages source file.
///
/// Walks `filename` up to the `site-packages/` (or `dist-packages/`)
/// directory, then scans `*.dist-info/METADATA` files to extract the
/// `Version:` field.
///
/// Matching strategy (in order):
/// 1. `top_level.txt` — each line is a top-level import name (*most reliable*).
/// 2. `RECORD` — CSV; checks for entries starting with `<pkg>/` or `<pkg>.py,`.
/// 3. Case-insensitive `<stem>.dist-info` name match (*fallback*).
///
/// Returns the version string on success, or an empty string on any failure.
pub fn resolve_version(filename: &str) -> String {
    let pkg_name = match path_to_package(filename) {
        Some(pkg) => pkg,
        None => return String::new(),
    };

    let site_pkg_idx = {
        let parts: Vec<&str> = filename.split('/').collect();
        let mut idx = None;
        for (i, part) in parts.iter().enumerate() {
            if *part == "site-packages" || *part == "dist-packages" {
                idx = Some(i);
                break;
            }
        }
        match idx {
            Some(i) => i,
            None => return String::new(),
        }
    };

    let site_dir: String = {
        let parts: Vec<&str> = filename.split('/').collect();
        parts[..=site_pkg_idx].join("/")
    };

    let Ok(dir) = std::fs::read_dir(&site_dir) else {
        return String::new();
    };

    let dist_infos: Vec<PathBuf> = dir
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.ends_with(".dist-info"))
                .unwrap_or(false)
        })
        .map(|e| e.path())
        .collect();

    if dist_infos.is_empty() {
        return String::new();
    }

    // 1. Check top_level.txt for a matching import name.
    for d in &dist_infos {
        let tl = d.join("top_level.txt");
        if let Ok(content) = std::fs::read_to_string(&tl) {
            if content.lines().any(|l| l.trim() == pkg_name) {
                let meta = d.join("METADATA");
                if let Ok(mc) = std::fs::read_to_string(&meta) {
                    if let Some(v) = parse_version(&mc) {
                        return v;
                    }
                }
            }
        }
    }

    // 2. Check RECORD for paths rooted at the package directory.
    for d in &dist_infos {
        let record = d.join("RECORD");
        if let Ok(content) = std::fs::read_to_string(&record) {
            let pfx_dir = format!("{}/", pkg_name);
            let pfx_mod = format!("{}.py,", pkg_name);
            let matches = content
                .lines()
                .any(|l| l.starts_with(&pfx_dir) || l.starts_with(&pfx_mod));
            if matches {
                let meta = d.join("METADATA");
                if let Ok(mc) = std::fs::read_to_string(&meta) {
                    if let Some(v) = parse_version(&mc) {
                        return v;
                    }
                }
            }
        }
    }

    // 3. Fallback: case-insensitive stem matching.
    let pkg_lower = pkg_name.to_lowercase();
    for d in &dist_infos {
        let stem = d.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if let Some(hyphen) = stem.rfind('-') {
            let cand = &stem[..hyphen];
            if cand.to_lowercase() == pkg_lower {
                let meta = d.join("METADATA");
                if let Ok(mc) = std::fs::read_to_string(&meta) {
                    if let Some(v) = parse_version(&mc) {
                        return v;
                    }
                }
            }
        }
        if stem.to_lowercase() == pkg_lower {
            let meta = d.join("METADATA");
            if let Ok(mc) = std::fs::read_to_string(&meta) {
                if let Some(v) = parse_version(&mc) {
                    return v;
                }
            }
        }
    }

    String::new()
}

/// Extract the `Version` field from a PEP 566 `METADATA` string.
fn parse_version(metadata: &str) -> Option<String> {
    for line in metadata.lines() {
        if let Some(value) = line.strip_prefix("Version:") {
            let v = value.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Return the file that actually exports `_PyEval_EvalFrameDefault` for this
/// interpreter — the binary itself for a statically-linked python, or its
/// `libpython3.x.so` for a shared build (the common modern case, e.g. the
/// python.org / hostedtoolcache builds). Attaching the uprobe to the bare
/// interpreter binary fails with "error resolving symbol" when the eval loop
/// lives in the shared library.
pub fn eval_frame_symbol_file(interp: &Path) -> PathBuf {
    resolve_eval_frame_file(interp).unwrap_or_else(|| interp.to_path_buf())
}

#[cfg(target_os = "linux")]
fn resolve_eval_frame_file(interp: &Path) -> Option<PathBuf> {
    const SYM: &str = "_PyEval_EvalFrameDefault";
    let data = std::fs::read(interp).ok()?;
    let elf = goblin::elf::Elf::parse(&data).ok()?;

    // 1. The interpreter binary exports the symbol itself -> attach to it.
    let exports = elf
        .dynsyms
        .iter()
        .any(|s| elf.dynstrtab.get_at(s.st_name) == Some(SYM));
    if exports {
        return Some(interp.to_path_buf());
    }

    // 2. Find the needed libpython soname (DT_NEEDED).
    let soname = elf
        .libraries
        .iter()
        .find(|l| l.starts_with("libpython3") && l.contains(".so"))
        .map(|l| l.to_string())?;

    // 3. Search RUNPATH/RPATH ($ORIGIN -> interp dir), ../lib, and standard dirs.
    let interp_dir = interp.parent()?;
    let origin = interp_dir.to_string_lossy();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for rp in elf.runpaths.iter().chain(elf.rpaths.iter()) {
        for part in rp.split(':') {
            dirs.push(PathBuf::from(part.replace("$ORIGIN", &origin)));
        }
    }
    dirs.push(interp_dir.join("../lib"));
    dirs.push(PathBuf::from("/usr/lib"));
    dirs.push(PathBuf::from("/usr/lib/x86_64-linux-gnu"));
    dirs.push(PathBuf::from("/lib/x86_64-linux-gnu"));
    for d in dirs {
        let cand = d.join(&soname);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn resolve_eval_frame_file(_interp: &Path) -> Option<PathBuf> {
    None
}

/// Inspect every PID currently visible in `/proc` and return the set of
/// distinct interpreter binaries we should attach a uprobe to.
///
/// Returns an empty vec on non-Linux developer hosts.
pub fn discover_interpreters() -> Vec<PathBuf> {
    let registry = InterpreterRegistry::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = match name.to_str() {
                Some(s) => s,
                None => continue,
            };
            if let Ok(pid) = s.parse::<u32>() {
                let _ = registry.detect(pid);
            }
        }
    }
    let mut bins: Vec<PathBuf> = registry.group_by_binary().into_keys().collect();
    bins.sort();
    bins.dedup();
    debug!(count = bins.len(), "discovered python interpreters");
    bins
}

/// Try to attach a CPython uprobe to a specific interpreter binary.
///
/// This is the entrypoint called from the agent main loop for each
/// distinct interpreter discovered on the node.  On macOS / non-Linux
/// dev hosts we return `Ok(())` after logging a warning so the rest of
/// the agent continues in observation-only mode.
pub fn try_attach_uprobe(binary: &Path) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if !binary.exists() {
            anyhow::bail!("interpreter {} does not exist", binary.display());
        }
        debug!(path = %binary.display(), "would attach uprobe to _PyEval_EvalFrameDefault");
        // The actual `program.attach(symbol, binary)` call lives in
        // `lib.rs` so we can share the loaded `Ebpf` instance.  This
        // function exists so the per-binary attach loop has a single
        // place to add binary-validation / symbol-lookup logic.
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        warn!(path = %binary.display(), "skipping CPython uprobe — not on Linux");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_to_package_site() {
        assert_eq!(
            path_to_package("/usr/local/lib/python3.11/site-packages/requests/sessions.py"),
            Some("requests".into())
        );
    }

    #[test]
    fn path_to_package_dist() {
        assert_eq!(
            path_to_package("/usr/lib/python3/dist-packages/yaml/parser.py"),
            Some("yaml".into())
        );
    }

    #[test]
    fn path_to_package_nested_namespace() {
        assert_eq!(
            path_to_package(
                "/app/.venv/lib/python3.12/site-packages/google/cloud/storage/__init__.py"
            ),
            Some("google".into())
        );
    }

    #[test]
    fn path_to_package_stdlib_returns_none() {
        assert_eq!(
            path_to_package("/usr/local/lib/python3.11/json/decoder.py"),
            None
        );
    }

    #[test]
    fn path_to_package_application_returns_none() {
        assert_eq!(path_to_package("/app/main.py"), None);
    }

    #[test]
    fn is_python_binary_accepts_versions() {
        assert!(is_python_binary(Path::new("/usr/bin/python")));
        assert!(is_python_binary(Path::new("/usr/bin/python3")));
        assert!(is_python_binary(Path::new("/usr/local/bin/python3.11")));
        assert!(is_python_binary(Path::new("/opt/conda/bin/python3.12")));
    }

    #[test]
    fn is_python_binary_rejects_non_python() {
        assert!(!is_python_binary(Path::new("/usr/bin/bash")));
        assert!(!is_python_binary(Path::new("/usr/bin/node")));
        assert!(!is_python_binary(Path::new("/usr/bin/python-coverage")));
    }

    #[test]
    fn registry_groups_pids_per_binary() {
        let reg = InterpreterRegistry::new();
        // We can't read /proc reliably on macOS dev hosts; smoke-test
        // the in-memory grouping via direct insertion.
        {
            let mut g = reg.inner.write().unwrap();
            g.insert(
                100,
                InterpreterInfo {
                    exe_path: PathBuf::from("/usr/bin/python3.11"),
                    uprobe_attached: false,
                },
            );
            g.insert(
                101,
                InterpreterInfo {
                    exe_path: PathBuf::from("/usr/bin/python3.11"),
                    uprobe_attached: false,
                },
            );
            g.insert(
                200,
                InterpreterInfo {
                    exe_path: PathBuf::from("/opt/conda/bin/python3.12"),
                    uprobe_attached: false,
                },
            );
        }
        let groups = reg.group_by_binary();
        assert_eq!(groups.len(), 2);
        let pylist = groups
            .get(&PathBuf::from("/usr/bin/python3.11"))
            .expect("group must exist");
        assert_eq!(pylist.len(), 2);
    }

    #[test]
    fn resolve_frame_zero_returns_none() {
        assert!(resolve_frame(1, 0).is_none());
    }

    #[test]
    fn decode_line_matches_cpython_311_linetable() {
        // Real co_linetable captured from python:3.11 for a function whose
        // `co_firstlineno` is 4, with `co_lines()`:
        //   [0,2)->4  [2,4)->5  [4,6)->5  [6,10)->5  [10,12)->5
        // (bytes: 80 00 d8 0b 0c 88 71 89 35 80 4c)
        let lt = [
            0x80, 0x00, 0xd8, 0x0b, 0x0c, 0x88, 0x71, 0x89, 0x35, 0x80, 0x4c,
        ];
        assert_eq!(decode_line(&lt, 4, 0), 4); // prologue @ def line
        assert_eq!(decode_line(&lt, 4, 2), 5);
        assert_eq!(decode_line(&lt, 4, 4), 5);
        assert_eq!(decode_line(&lt, 4, 6), 5);
        assert_eq!(decode_line(&lt, 4, 8), 5);
        assert_eq!(decode_line(&lt, 4, 10), 5);
        // Past the end of the table -> no covering entry.
        assert_eq!(decode_line(&lt, 4, 1000), -1);
    }

    #[test]
    fn decode_line_second_fixture() {
        // A second real linetable (function with an intermediate statement):
        //   bytes: 80 00 d8 06 07 80 41 d8 0b 0c 80 48, co_firstlineno = 2
        let lt = [
            0x80, 0x00, 0xd8, 0x06, 0x07, 0x80, 0x41, 0xd8, 0x0b, 0x0c, 0x80, 0x48,
        ];
        // First entry (SHORT, len 1) covers [0,2) at the def line.
        assert_eq!(decode_line(&lt, 2, 0), 2);
        // Following ONE_LINE1 entry advances one line.
        assert_eq!(decode_line(&lt, 2, 2), 3);
    }

    // ── resolve_version tests ──────────────────────────────────────────

    /// Helper: creates a temporary directory and cleans up on drop.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("sentinel-test-py-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        /// Convenience: write a file (creating parent dirs).
        fn write(&self, rel: &str, content: &str) {
            let full = self.path.join(rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, content).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn resolve_version_top_level_found() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("requests");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let dist_info = site.join("requests-2.31.0.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
        )
        .unwrap();
        std::fs::write(dist_info.join("top_level.txt"), "requests\nurllib3\n").unwrap();

        let path = pkg_dir.join("sessions.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "2.31.0");
    }

    #[test]
    fn resolve_version_import_name_mismatch() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("yaml");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let dist_info = site.join("PyYAML-6.0.1.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: PyYAML\nVersion: 6.0.1\n",
        )
        .unwrap();
        std::fs::write(dist_info.join("top_level.txt"), "yaml\n").unwrap();

        let path = pkg_dir.join("__init__.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "6.0.1");
    }

    #[test]
    fn resolve_version_record_fallback() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("six");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        // No top_level.txt — only RECORD
        let dist_info = site.join("six-1.16.0.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n",
        )
        .unwrap();
        std::fs::write(
            dist_info.join("RECORD"),
            "six/__init__.py,sha256=abc,100\nsix.py,,\n",
        )
        .unwrap();

        let path = pkg_dir.join("__init__.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "1.16.0");
    }

    #[test]
    fn resolve_version_name_fallback() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("simplepkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        // Neither top_level.txt nor RECORD — rely on name-match fallback
        let dist_info = site.join("simplepkg-0.9.0.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: simplepkg\nVersion: 0.9.0\n",
        )
        .unwrap();

        let path = pkg_dir.join("mod.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "0.9.0");
    }

    #[test]
    fn resolve_version_not_found() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("nometa");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        // No dist-info dir at all.

        let path = pkg_dir.join("mod.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "");
    }

    #[test]
    fn resolve_version_outside_site_packages() {
        assert_eq!(resolve_version("/app/main.py"), "");
        assert_eq!(resolve_version("/usr/lib/python3.11/json/decoder.py"), "");
    }

    #[test]
    fn resolve_version_different_distinfo_no_match() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3.11/site-packages");
        let pkg_dir = site.join("mypkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        // Dist-info for a different package
        let dist_info = site.join("otherpkg-1.0.0.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: otherpkg\nVersion: 1.0.0\n",
        )
        .unwrap();
        std::fs::write(dist_info.join("top_level.txt"), "otherpkg\n").unwrap();

        let path = pkg_dir.join("mod.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "");
    }

    #[test]
    fn resolve_version_dist_packages() {
        let td = TempDir::new();
        let site = td.path().join("lib/python3/dist-packages");
        let pkg_dir = site.join("yaml");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let dist_info = site.join("PyYAML-6.0.1.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: PyYAML\nVersion: 6.0.1\n",
        )
        .unwrap();
        std::fs::write(dist_info.join("top_level.txt"), "yaml\n").unwrap();

        let path = pkg_dir.join("parser.py");
        let path_str = path.to_string_lossy().into_owned();
        assert_eq!(resolve_version(&path_str), "6.0.1");
    }

    #[test]
    fn parse_version_extracts_value() {
        let meta = "Metadata-Version: 2.1\nName: foo\nVersion: 1.2.3\n";
        assert_eq!(parse_version(meta), Some("1.2.3".into()));
    }

    #[test]
    fn parse_version_missing_field() {
        let meta = "Metadata-Version: 2.1\nName: foo\n";
        assert_eq!(parse_version(meta), None);
    }

    #[test]
    fn parse_version_empty_value() {
        let meta = "Metadata-Version: 2.1\nVersion:\nName: foo\n";
        assert_eq!(parse_version(meta), None);
    }
}
