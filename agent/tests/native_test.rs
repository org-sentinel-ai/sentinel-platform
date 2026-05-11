//! Integration-style unit tests for native binary attribution.
//!
//! Exercises the /proc discovery heuristic and ELF parsing helpers
//! using mock filesystem trees and synthetic ELF bytes so the suite
//! runs without root on any platform.

use sentinel_agent::native::{
    check_elf_for_frame_pointers, discover_native_pids_in_dir, has_go_sections,
    is_java_binary, is_known_interpreter, resolve_elf_symbol_bytes,
};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// =====================================================================
// Mock /proc tests
// =====================================================================

fn mk_test_dir() -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = PathBuf::from(format!("/tmp/sentinel-native-test-{}", ts));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
#[cfg(unix)]
fn discovers_native_pids_excluding_interpreters() {
    let proc_dir = mk_test_dir();

    // Python process
    let d = proc_dir.join("1000");
    std::fs::create_dir(&d).unwrap();
    std::os::unix::fs::symlink("/usr/bin/python3.11", d.join("exe")).unwrap();

    // Node process
    let d = proc_dir.join("1001");
    std::fs::create_dir(&d).unwrap();
    std::os::unix::fs::symlink("/usr/bin/node", d.join("exe")).unwrap();

    // Java process
    let d = proc_dir.join("1002");
    std::fs::create_dir(&d).unwrap();
    std::os::unix::fs::symlink("/usr/bin/java", d.join("exe")).unwrap();

    // Native process
    let d = proc_dir.join("2000");
    std::fs::create_dir(&d).unwrap();
    std::os::unix::fs::symlink("/opt/myapp/server", d.join("exe")).unwrap();

    let pids = discover_native_pids_in_dir(&proc_dir);
    assert_eq!(pids, vec![2000]);

    let _ = std::fs::remove_dir_all(&proc_dir);
}

#[test]
#[cfg(unix)]
fn ignores_non_numeric_proc_entries() {
    let proc_dir = mk_test_dir();
    std::fs::write(proc_dir.join("self"), b"").unwrap();
    std::fs::write(proc_dir.join("thread-self"), b"").unwrap();

    let d = proc_dir.join("3000");
    std::fs::create_dir(&d).unwrap();
    std::os::unix::fs::symlink("/usr/bin/cat", d.join("exe")).unwrap();

    let pids = discover_native_pids_in_dir(&proc_dir);
    assert_eq!(pids, vec![3000]);

    let _ = std::fs::remove_dir_all(&proc_dir);
}

// =====================================================================
// Interpreter heuristic tests
// =====================================================================

#[test]
fn is_java_binary_matches() {
    assert!(is_java_binary(Path::new("/usr/bin/java")));
    assert!(is_java_binary(Path::new("/usr/bin/javac")));
    assert!(is_java_binary(Path::new("C:/Program Files/Java/jre/bin/java.exe")));
    assert!(!is_java_binary(Path::new("/usr/bin/python3")));
    assert!(!is_java_binary(Path::new("/usr/bin/node")));
}

#[test]
fn is_known_interpreter_excludes_python_and_node() {
    assert!(is_known_interpreter(Path::new("/usr/bin/python3.11")));
    assert!(is_known_interpreter(Path::new("/usr/local/bin/node")));
    assert!(!is_known_interpreter(Path::new("/usr/bin/cat")));
    assert!(!is_known_interpreter(Path::new("/opt/myapp/server")));
}

// =====================================================================
// Mock ELF tests
// =====================================================================

#[test]
fn has_go_sections_detects_go_elf() {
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
    let (name, offset) = resolve_elf_symbol_bytes(&bytes, load_base + 0x1010, load_base).unwrap();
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

// =====================================================================
// Minimal ELF64 construction helpers
// =====================================================================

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

fn minimal_elf_with_sections(names: &[&str]) -> Vec<u8> {
    build_elf(names, vec![], goblin::elf::header::ET_EXEC)
}

fn minimal_elf_with_frame_pointer_note() -> Vec<u8> {
    let mut desc = vec![];
    desc.extend_from_slice(&0xC000_8002u32.to_le_bytes());
    desc.extend_from_slice(&4u32.to_le_bytes());
    desc.extend_from_slice(&0x0000_0004u32.to_le_bytes());
    desc.extend_from_slice(&[0u8; 4]);

    let mut note = vec![];
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&16u32.to_le_bytes());
    note.extend_from_slice(&5u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&desc);

    build_elf(
        &[".note.gnu.property"],
        vec![(".note.gnu.property", note)],
        goblin::elf::header::ET_EXEC,
    )
}

fn minimal_elf_with_symbol(st_value: u64, name: &str, pie: bool) -> Vec<u8> {
    let e_type = if pie {
        goblin::elf::header::ET_DYN
    } else {
        goblin::elf::header::ET_EXEC
    };

    let mut strtab = vec![0u8];
    let name_offset = strtab.len();
    strtab.extend_from_slice(name.as_bytes());
    strtab.push(0);

    let mut sym_data = vec![0u8; 24];
    sym_data[0..4].copy_from_slice(&(name_offset as u32).to_le_bytes());
    sym_data[4] = 0x12;
    sym_data[5] = 0;
    sym_data[6..8].copy_from_slice(&1u16.to_le_bytes());
    sym_data[8..16].copy_from_slice(&st_value.to_le_bytes());
    sym_data[16..24].copy_from_slice(&0x100u64.to_le_bytes());

    build_elf(
        &[".text", ".symtab", ".strtab"],
        vec![
            (".text", vec![]),
            (".symtab", sym_data),
            (".strtab", strtab),
        ],
        e_type,
    )
}

fn minimal_elf_with_build_id(id: &[u8]) -> Vec<u8> {
    let mut note = vec![];
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&(id.len() as u32).to_le_bytes());
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(id);
    while note.len() % 4 != 0 {
        note.push(0);
    }
    build_elf(
        &[".note.gnu.build-id"],
        vec![(".note.gnu.build-id", note)],
        goblin::elf::header::ET_EXEC,
    )
}

fn build_elf(
    section_names: &[&str],
    extra_sections: Vec<(&str, Vec<u8>)>,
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
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        });
        data_offset += aligned_size;
    }

    let shstrtab_name_offset = shstrtab.len();
    shstrtab.extend_from_slice(b".shstrtab\0");
    let shstrtab_data_offset = data_offset;
    let shstrtab_size = shstrtab.len() as u64;
    data_offset += align_up(shstrtab_size, 8);

    let shoff = data_offset;

    let mut buf: Vec<u8> =
        Vec::with_capacity((shoff as usize) + shdrs.len() * size_of::<Shdr64>() + size_of::<Shdr64>());

    let ehdr = Ehdr64 {
        e_ident: [
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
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
    let bytes = unsafe {
        std::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>())
    };
    buf.extend_from_slice(bytes);
}
