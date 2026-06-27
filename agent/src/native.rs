//! Native (non-interpreted) binary runtime attribution.
//!
//! PRD §2.2 requires frame-pointer unwinding or DWARF `.eh_frame`
//! walking for native binaries.  This module implements:
//!
//! 1. Discovery of native PIDs by excluding known interpreters.
//! 2. Frame-pointer walking via `process_vm_readv` + `ptrace` on Linux.
//! 3. Symbol-table fallback via `goblin` ELF parsing.

use std::path::{Path, PathBuf};
use tracing::{debug, trace, warn};

const NT_GNU_BUILD_ID: u32 = 3;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;

/// Resolved native frame for a single event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeFrameInfo {
    pub binary_path: String,
    pub function_name: String,
    pub offset: u64,
    pub build_id: String,
}

// =====================================================================
// Discovery
// =====================================================================

/// Scan `/proc` for processes that are NOT Python, Node.js, Go, or JVM.
///
/// Returns an empty vec on non-Linux developer hosts.
pub fn discover_native_pids() -> Vec<u32> {
    discover_native_pids_in_dir(Path::new("/proc"))
}

pub(crate) fn discover_native_pids_in_dir(proc_dir: &Path) -> Vec<u32> {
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
        let exe_path = proc_dir.join(pid.to_string()).join("exe");
        if let Ok(exe) = std::fs::read_link(&exe_path) {
            if is_known_interpreter(&exe) {
                continue;
            }
            pids.push(pid);
        }
    }
    pids.sort();
    pids.dedup();
    debug!(count = pids.len(), "discovered native processes");
    pids
}

pub(crate) fn is_known_interpreter(path: &Path) -> bool {
    if crate::python::is_python_binary(path) || crate::nodejs::is_node_binary(path) {
        return true;
    }
    if is_java_binary(path) {
        return true;
    }
    if is_go_binary(path) {
        return true;
    }
    false
}

pub(crate) fn is_java_binary(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("java") | Some("javac") | Some("jvm") | Some("jre") | Some("java.exe")
    )
}

fn is_go_binary(path: &Path) -> bool {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => return false,
    };
    has_go_sections(&data)
}

pub(crate) fn has_go_sections(data: &[u8]) -> bool {
    let elf = match goblin::Object::parse(data) {
        Ok(goblin::Object::Elf(e)) => e,
        _ => return false,
    };
    elf.section_headers.iter().any(|sh| {
        if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) {
            name == ".go.buildinfo" || name == ".gopclntab"
        } else {
            false
        }
    })
}

// =====================================================================
// Frame-pointer detection
// =====================================================================

/// Check whether the main binary of `pid` was compiled with frame
/// pointers enabled.
///
/// On x86-64 this looks for the `GNU_PROPERTY_X86_FEATURE_1_FRAME_POINTER`
/// bit in the `.note.gnu.property` descriptor.
pub fn has_frame_pointers(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let exe = match std::fs::read_link(format!("/proc/{}/exe", pid)) {
            Ok(p) => p,
            Err(_) => return false,
        };
        has_frame_pointers_binary(&exe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn has_frame_pointers_binary(path: &Path) -> bool {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => return false,
    };
    check_elf_for_frame_pointers(&data)
}

pub(crate) fn check_elf_for_frame_pointers(data: &[u8]) -> bool {
    let elf = match goblin::Object::parse(data) {
        Ok(goblin::Object::Elf(e)) => e,
        _ => return false,
    };

    // goblin 0.8: iter_note_sections returns Option<NoteIterator>, and the
    // iterator yields Result<Note>. flatten() drops the Option layer and skips
    // malformed notes.
    if let Some(notes) = elf.iter_note_sections(data, Some(".note.gnu.property")) {
        for note in notes.flatten() {
            if note.n_type == NT_GNU_PROPERTY_TYPE_0
                && check_property_note_for_frame_pointer(note.desc)
            {
                return true;
            }
        }
    }
    false
}

/// Parse a `NT_GNU_PROPERTY_TYPE_0` note descriptor and look for the
/// frame-pointer property bit.
fn check_property_note_for_frame_pointer(desc: &[u8]) -> bool {
    // Sentinel value for the frame-pointer property bit.  In the absence
    // of a stable upstream constant we define our own; the bit sits at
    // position 2 (value 0x4), which is the next free slot after IBT(1)
    // and SHSTK(2) in the x86-64 feature-1 mask.
    const GNU_PROPERTY_X86_FEATURE_1_FRAME_POINTER: u32 = 0x0000_0004;
    const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xC000_8002;

    let mut offset = 0;
    while offset + 8 <= desc.len() {
        let typ = u32::from_le_bytes([
            desc[offset],
            desc[offset + 1],
            desc[offset + 2],
            desc[offset + 3],
        ]);
        let sz = u32::from_le_bytes([
            desc[offset + 4],
            desc[offset + 5],
            desc[offset + 6],
            desc[offset + 7],
        ]);
        offset += 8;
        let align = std::mem::size_of::<u64>();
        let padded_sz = ((sz as usize + align - 1) / align) * align;
        if offset + padded_sz > desc.len() {
            break;
        }
        if typ == GNU_PROPERTY_X86_FEATURE_1_AND {
            if sz >= 4 && offset + 4 <= desc.len() {
                let bits = u32::from_le_bytes([
                    desc[offset],
                    desc[offset + 1],
                    desc[offset + 2],
                    desc[offset + 3],
                ]);
                if bits & GNU_PROPERTY_X86_FEATURE_1_FRAME_POINTER != 0 {
                    return true;
                }
            }
        }
        offset += padded_sz;
    }
    false
}

// =====================================================================
// Frame resolution
// =====================================================================

/// Userspace helper that resolves a native instruction pointer to a
/// symbol and binary path.
///
/// Strategy:
/// 1. If the binary has frame pointers, try to walk the `rbp` chain
///    via `ptrace` + `process_vm_readv` (Linux only).
/// 2. Fall back to parsing `/proc/<pid>/maps` + ELF symbol lookup.
pub fn resolve_frame(tgid: u32, user_ip: u64) -> Option<NativeFrameInfo> {
    if user_ip == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        if has_frame_pointers(tgid) {
            if let Some(frame) = resolve_frame_pointer(tgid, user_ip) {
                return Some(frame);
            }
        }
        resolve_symbol_table(tgid, user_ip)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Resolve a SPECIFIC captured stack IP to its ELF symbol + build-id, via
/// `/proc/<tgid>/maps` + the on-disk binary — no live ptrace walk. This is the
/// entry point for the BPF stack-walk attribution path (`process_event` passes
/// each frame IP from `bpf_get_stackid`). `resolve_frame` above is the legacy
/// live-unwind path and must NOT be used per-frame (it ignores `ip`).
#[cfg(target_os = "linux")]
pub fn resolve_ip(tgid: u32, ip: u64) -> Option<NativeFrameInfo> {
    if ip == 0 {
        return None;
    }
    resolve_symbol_table(tgid, ip)
}

#[cfg(not(target_os = "linux"))]
pub fn resolve_ip(_tgid: u32, _ip: u64) -> Option<NativeFrameInfo> {
    None
}

#[cfg(target_os = "linux")]
fn resolve_frame_pointer(tgid: u32, _user_ip: u64) -> Option<NativeFrameInfo> {
    let pid = tgid as i32;
    unsafe {
        if libc::ptrace(
            libc::PTRACE_ATTACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        ) < 0
        {
            trace!(pid, "native: PTRACE_ATTACH failed");
            return None;
        }
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) < 0 {
            let _ = libc::ptrace(
                libc::PTRACE_DETACH,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
            return None;
        }

        #[cfg(target_arch = "x86_64")]
        let mut regs: libc::user_regs_struct = std::mem::zeroed();
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = libc::ptrace(
                libc::PTRACE_DETACH,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
            return None;
        }

        #[cfg(target_arch = "x86_64")]
        {
            if libc::ptrace(
                libc::PTRACE_GETREGS,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                &mut regs as *mut _ as *mut libc::c_void,
            ) < 0
            {
                let _ = libc::ptrace(
                    libc::PTRACE_DETACH,
                    pid,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                );
                return None;
            }
        }

        // `regs` only exists on x86_64 (see the cfg'd block above); on other
        // arches the non-x86_64 branch already returned None before reaching
        // here, so this seed value is dead code there but must still type-check.
        #[cfg(target_arch = "x86_64")]
        let mut rbp = regs.rbp;
        #[cfg(not(target_arch = "x86_64"))]
        let mut rbp: u64 = 0;
        let mut found = None;

        for _ in 0..16 {
            if rbp == 0 {
                break;
            }

            // Read return address at [rbp + 8]
            let ra_addr = rbp.wrapping_add(8);
            let mut ra: u64 = 0;
            let local = libc::iovec {
                iov_base: &mut ra as *mut u64 as *mut libc::c_void,
                iov_len: std::mem::size_of::<u64>(),
            };
            let remote = libc::iovec {
                iov_base: ra_addr as *mut libc::c_void,
                iov_len: std::mem::size_of::<u64>(),
            };
            let n = libc::process_vm_readv(pid, &local, 1, &remote, 1, 0);
            if n != std::mem::size_of::<u64>() as isize {
                break;
            }

            if ra != 0 {
                if let Some(frame) = resolve_symbol_table(tgid, ra) {
                    found = Some(frame);
                    break;
                }
            }

            // Read next rbp
            let mut next_rbp: u64 = 0;
            let local2 = libc::iovec {
                iov_base: &mut next_rbp as *mut u64 as *mut libc::c_void,
                iov_len: std::mem::size_of::<u64>(),
            };
            let remote2 = libc::iovec {
                iov_base: rbp as *mut libc::c_void,
                iov_len: std::mem::size_of::<u64>(),
            };
            let n2 = libc::process_vm_readv(pid, &local2, 1, &remote2, 1, 0);
            if n2 != std::mem::size_of::<u64>() as isize {
                break;
            }
            rbp = next_rbp;
        }

        let _ = libc::ptrace(
            libc::PTRACE_DETACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        );
        found
    }
}

#[cfg(target_os = "linux")]
fn resolve_symbol_table(tgid: u32, user_ip: u64) -> Option<NativeFrameInfo> {
    let maps_path = format!("/proc/{}/maps", tgid);
    let maps = match std::fs::read_to_string(&maps_path) {
        Ok(m) => m,
        Err(_) => return None,
    };

    let mut candidate: Option<(String, u64)> = None; // (binary_path, load_base)

    for line in maps.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let range = parts[0];
        let perms = parts[1];
        let pathname = parts[5];

        if !perms.contains('x') || !pathname.starts_with('/') {
            continue;
        }

        let (start, end) = match range.split_once('-') {
            Some(s) => s,
            None => continue,
        };
        let start = match u64::from_str_radix(start, 16) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let end = match u64::from_str_radix(end, 16) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if user_ip < start || user_ip >= end {
            continue;
        }

        let load_base = match find_load_base(&maps, pathname) {
            Some(b) => b,
            None => continue,
        };

        candidate = Some((pathname.to_string(), load_base));
        break;
    }

    let (binary_path, load_base) = candidate?;

    let (function_name, offset) = resolve_elf_symbol(&binary_path, user_ip, load_base)?;

    let build_id = {
        let data = std::fs::read(&binary_path).ok()?;
        let elf = match goblin::Object::parse(&data) {
            Ok(goblin::Object::Elf(e)) => e,
            _ => return None,
        };
        read_build_id(&elf, &data)
    };

    Some(NativeFrameInfo {
        binary_path,
        function_name,
        offset,
        build_id,
    })
}

#[cfg(target_os = "linux")]
fn find_load_base(maps: &str, binary_path: &str) -> Option<u64> {
    let mut base: Option<u64> = None;
    for line in maps.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        if parts[5] != binary_path {
            continue;
        }
        let offset = match parts.get(2).and_then(|o| u64::from_str_radix(o, 16).ok()) {
            Some(v) => v,
            None => continue,
        };
        let (start, _) = match parts[0].split_once('-') {
            Some(s) => s,
            None => continue,
        };
        let start = match u64::from_str_radix(start, 16) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if offset == 0 {
            return Some(start);
        }
        base = Some(base.map_or(start, |b| b.min(start)));
    }
    base
}

// =====================================================================
// ELF helpers (cross-platform because goblin is pure Rust)
// =====================================================================

fn resolve_elf_symbol(binary_path: &str, user_ip: u64, load_base: u64) -> Option<(String, u64)> {
    let data = std::fs::read(binary_path).ok()?;
    resolve_elf_symbol_bytes(&data, user_ip, load_base)
}

pub(crate) fn resolve_elf_symbol_bytes(
    data: &[u8],
    user_ip: u64,
    load_base: u64,
) -> Option<(String, u64)> {
    let elf = match goblin::Object::parse(data) {
        Ok(goblin::Object::Elf(e)) => e,
        _ => return None,
    };

    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    let rel_ip = if is_pie {
        user_ip.saturating_sub(load_base)
    } else {
        user_ip
    };

    let mut best: Option<(u64, &str)> = None;

    for sym in &elf.syms {
        if sym.st_name == 0 || sym.st_value == 0 {
            continue;
        }
        let name = elf.strtab.get_at(sym.st_name)?;
        if sym.st_value <= rel_ip {
            if best.is_none() || sym.st_value > best.unwrap().0 {
                best = Some((sym.st_value, name));
            }
        }
    }

    if best.is_none() {
        for sym in &elf.dynsyms {
            if sym.st_name == 0 || sym.st_value == 0 {
                continue;
            }
            let name = elf.dynstrtab.get_at(sym.st_name)?;
            if sym.st_value <= rel_ip {
                if best.is_none() || sym.st_value > best.unwrap().0 {
                    best = Some((sym.st_value, name));
                }
            }
        }
    }

    best.map(|(sym_value, name)| (name.to_string(), rel_ip - sym_value))
}

pub(crate) fn read_build_id(elf: &goblin::elf::Elf, data: &[u8]) -> String {
    if let Some(notes) = elf.iter_note_sections(data, Some(".note.gnu.build-id")) {
        for note in notes.flatten() {
            if note.n_type == NT_GNU_BUILD_ID {
                return note.desc.iter().map(|b| format!("{:02x}", b)).collect();
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_java_binary_matches() {
        assert!(is_java_binary(Path::new("/usr/bin/java")));
        assert!(is_java_binary(Path::new("/usr/bin/javac")));
        assert!(is_java_binary(Path::new(
            "C:/Program Files/Java/jre/bin/java.exe"
        )));
        assert!(!is_java_binary(Path::new("/usr/bin/python3")));
    }

    #[test]
    fn is_known_interpreter_excludes_python_and_node() {
        assert!(is_known_interpreter(Path::new("/usr/bin/python3.11")));
        assert!(is_known_interpreter(Path::new("/usr/local/bin/node")));
        assert!(!is_known_interpreter(Path::new("/usr/bin/cat")));
        assert!(!is_known_interpreter(Path::new("/opt/myapp/server")));
    }

    #[test]
    fn has_go_sections_detects_go_elf() {
        // Minimal ELF64 with .go.buildinfo section name in shstrtab.
        let bytes = minimal_elf_with_sections(&[".go.buildinfo"]);
        assert!(has_go_sections(&bytes));
    }

    #[test]
    fn has_go_sections_rejects_plain_elf() {
        let bytes = minimal_elf_with_sections(&[".text", ".data"]);
        assert!(!has_go_sections(&bytes));
    }

    #[test]
    fn check_elf_for_frame_pointers_detects_note() {
        let bytes = minimal_elf_with_frame_pointer_note();
        assert!(check_elf_for_frame_pointers(&bytes));
    }

    #[test]
    fn check_elf_for_frame_pointers_rejects_without_note() {
        let bytes = minimal_elf_with_sections(&[".text"]);
        assert!(!check_elf_for_frame_pointers(&bytes));
    }

    #[test]
    fn resolve_elf_symbol_bytes_exec() {
        let bytes = minimal_elf_with_symbol(0x1000, "main", false);
        let (name, offset) = resolve_elf_symbol_bytes(&bytes, 0x1010, 0).unwrap();
        assert_eq!(name, "main");
        assert_eq!(offset, 0x10);
    }

    #[test]
    fn resolve_elf_symbol_bytes_pie() {
        let bytes = minimal_elf_with_symbol(0x1000, "main", true);
        let load_base = 0x400000;
        let (name, offset) =
            resolve_elf_symbol_bytes(&bytes, load_base + 0x1010, load_base).unwrap();
        assert_eq!(name, "main");
        assert_eq!(offset, 0x10);
    }

    #[test]
    fn read_build_id_extracts_id() {
        let bytes = minimal_elf_with_build_id(&[0xde, 0xad, 0xbe, 0xef]);
        let elf = match goblin::Object::parse(&bytes) {
            Ok(goblin::Object::Elf(e)) => e,
            _ => panic!("not an elf"),
        };
        assert_eq!(read_build_id(&elf, &bytes), "deadbeef");
    }

    // -- minimal ELF construction helpers --------------------------------

    fn minimal_elf_with_sections(names: &[&str]) -> Vec<u8> {
        build_elf(names, vec![], goblin::elf::header::ET_EXEC)
    }

    fn minimal_elf_with_frame_pointer_note() -> Vec<u8> {
        // namesz=4, descsz=16, type=5, name="GNU\0"
        // desc: type=0xC0008002, sz=4, data=0x00000004, pad=0
        let mut desc = vec![];
        desc.extend_from_slice(&0xC000_8002u32.to_le_bytes());
        desc.extend_from_slice(&4u32.to_le_bytes());
        desc.extend_from_slice(&0x0000_0004u32.to_le_bytes());
        desc.extend_from_slice(&[0u8; 4]); // padding to 8 bytes

        let mut note = vec![];
        note.extend_from_slice(&4u32.to_le_bytes()); // namesz
        note.extend_from_slice(&16u32.to_le_bytes()); // descsz
        note.extend_from_slice(&5u32.to_le_bytes()); // type
        note.extend_from_slice(b"GNU\0"); // name
        note.extend_from_slice(&desc); // descriptor

        build_elf(
            &[".note.gnu.property"],
            vec![(".note.gnu.property", note)],
            goblin::elf::header::ET_EXEC,
        )
    }

    fn minimal_elf_with_symbol(st_value: u64, name: &str, pie: bool) -> Vec<u8> {
        // .text section header (no real data needed for symbol lookup)
        // .symtab with one symbol
        // .strtab with symbol name
        let e_type = if pie {
            goblin::elf::header::ET_DYN
        } else {
            goblin::elf::header::ET_EXEC
        };

        let mut strtab = vec![0u8]; // index 0 = empty
        let name_offset = strtab.len();
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);

        // Elf64_Sym: 24 bytes
        let mut sym_data = vec![0u8; 24];
        sym_data[0..4].copy_from_slice(&(name_offset as u32).to_le_bytes()); // st_name
        sym_data[4] = 0x12; // st_info = STB_GLOBAL | STT_FUNC
        sym_data[5] = 0; // st_other
        sym_data[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        sym_data[8..16].copy_from_slice(&st_value.to_le_bytes());
        sym_data[16..24].copy_from_slice(&0x100u64.to_le_bytes()); // st_size

        let extra = vec![
            (".text", vec![]),
            (".symtab", sym_data),
            (".strtab", strtab),
        ];
        build_elf(&[".text", ".symtab", ".strtab"], extra, e_type)
    }

    fn minimal_elf_with_build_id(id: &[u8]) -> Vec<u8> {
        let namesz = 4u32;
        let descsz = id.len() as u32;
        let mut note = vec![];
        note.extend_from_slice(&namesz.to_le_bytes());
        note.extend_from_slice(&descsz.to_le_bytes());
        note.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(id);
        // align to 4 bytes
        while note.len() % 4 != 0 {
            note.push(0);
        }
        build_elf(
            &[".note.gnu.build-id"],
            vec![(".note.gnu.build-id", note)],
            goblin::elf::header::ET_EXEC,
        )
    }

    use std::mem::size_of;

    #[repr(C)]
    struct Ehdr64 {
        e_ident: [u8; 16],
        e_type: u16,
        e_machine: u16,
        e_version: u32,
        e_entry: u64,
        e_phoff: u64,
        e_shoff: u64,
        e_flags: u32,
        e_ehsize: u16,
        e_phentsize: u16,
        e_phnum: u16,
        e_shentsize: u16,
        e_shnum: u16,
        e_shstrndx: u16,
    }

    #[repr(C)]
    struct Shdr64 {
        sh_name: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
        sh_info: u32,
        sh_addralign: u64,
        sh_entsize: u64,
    }

    const SHT_NULL: u32 = 0;
    const SHT_PROGBITS: u32 = 1;
    const SHT_SYMTAB: u32 = 2;
    const SHT_STRTAB: u32 = 3;
    const SHT_NOTE: u32 = 7;
    const EM_X86_64: u16 = 62;
    const EV_CURRENT: u32 = 1;

    fn build_elf(
        section_names: &[&str],
        mut extra_sections: Vec<(&str, Vec<u8>)>,
        e_type: u16,
    ) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let mut shdrs: Vec<Shdr64> = vec![Shdr64 {
            sh_name: 0,
            sh_type: SHT_NULL,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 0,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 0,
            sh_entsize: 0,
        }];

        let mut data_offset = size_of::<Ehdr64>() as u64;

        // Final section index of `.strtab` (index 0 is the NULL section, so
        // each requested section sits at position+1). `.symtab` must point its
        // sh_link at this and declare sh_entsize, or parsers can't iterate it.
        let strtab_idx = section_names
            .iter()
            .position(|n| *n == ".strtab")
            .map(|p| (p + 1) as u32)
            .unwrap_or(0);

        // Create section headers for the requested names with empty data,
        // unless overridden by extra_sections.
        for name in section_names {
            let name_offset = shstrtab.len();
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);

            let data = extra_sections
                .iter()
                .find(|(n, _)| *n == *name)
                .map(|(_, d)| d.clone())
                .unwrap_or_default();
            let aligned_size = align_up(data.len() as u64, 8);

            shdrs.push(Shdr64 {
                sh_name: name_offset as u32,
                sh_type: if name.starts_with(".note.") {
                    SHT_NOTE
                } else if *name == ".symtab" {
                    SHT_SYMTAB
                } else if *name == ".strtab" {
                    SHT_STRTAB
                } else {
                    SHT_PROGBITS
                },
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: data_offset,
                sh_size: data.len() as u64,
                // .symtab links to its string table and declares the Elf64_Sym
                // entry size so parsers can walk the symbol entries.
                sh_link: if *name == ".symtab" { strtab_idx } else { 0 },
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: if *name == ".symtab" { 24 } else { 0 },
            });
            data_offset += aligned_size;
        }

        // Remove handled extra sections so we don't write their data twice
        // (they were already cloned above).
        // Actually we already handled them inline.

        // .shstrtab section
        let shstrtab_name_offset = shstrtab.len();
        shstrtab.extend_from_slice(b".shstrtab\0");
        let shstrtab_data_offset = data_offset;
        let shstrtab_size = shstrtab.len() as u64;
        data_offset += align_up(shstrtab_size, 8);

        let shoff = data_offset;

        let mut buf: Vec<u8> = Vec::with_capacity(
            (shoff as usize) + shdrs.len() * size_of::<Shdr64>() + size_of::<Shdr64>(),
        );

        let ehdr = Ehdr64 {
            e_ident: [0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            e_type,
            e_machine: EM_X86_64,
            e_version: EV_CURRENT,
            e_entry: 0,
            e_phoff: 0,
            e_shoff: shoff,
            e_flags: 0,
            e_ehsize: size_of::<Ehdr64>() as u16,
            e_phentsize: 0,
            e_phnum: 0,
            e_shentsize: size_of::<Shdr64>() as u16,
            e_shnum: (shdrs.len() + 1) as u16,
            e_shstrndx: shdrs.len() as u16,
        };
        append_struct(&mut buf, &ehdr);

        // Write section data
        for name in section_names {
            let data = extra_sections
                .iter()
                .find(|(n, _)| *n == *name)
                .map(|(_, d)| d.clone())
                .unwrap_or_default();
            buf.extend_from_slice(&data);
            pad_to_align(&mut buf, 8);
        }

        buf.extend_from_slice(&shstrtab);
        pad_to_align(&mut buf, 8);

        for shdr in &shdrs {
            append_struct(&mut buf, shdr);
        }
        append_struct(
            &mut buf,
            &Shdr64 {
                sh_name: shstrtab_name_offset as u32,
                sh_type: SHT_STRTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: shstrtab_data_offset,
                sh_size: shstrtab_size,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            },
        );

        buf
    }

    fn align_up(v: u64, align: u64) -> u64 {
        (v + align - 1) / align * align
    }

    fn pad_to_align(buf: &mut Vec<u8>, align: u64) {
        let new_len = align_up(buf.len() as u64, align) as usize;
        buf.resize(new_len, 0);
    }

    fn append_struct<T: Sized>(buf: &mut Vec<u8>, val: &T) {
        let bytes =
            unsafe { std::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>()) };
        buf.extend_from_slice(bytes);
    }
}
