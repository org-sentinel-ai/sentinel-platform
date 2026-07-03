//! Userspace mirrors of BPF event structs.
//!
//! These structs MUST stay binary-compatible with the corresponding
//! `#[repr(C)]` definitions in `agent-ebpf/src/main.rs` and
//! `agent-ebpf/src/lsm.rs`.  We duplicate them here (rather than
//! depending on the BPF crate) because the BPF crate is `no_std` and
//! built with a different target triple — linking it from the
//! userspace agent would require dual-target builds for every shared
//! type, which is more brittle than the small amount of duplication.

/// Mirror of `agent_ebpf::ConnectEvent`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ConnectEvent {
    pub pid: u32,
    pub tgid: u32,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub family: u16,
    pub timestamp_ns: u64,
    pub user_ip: u64,
    pub stack_id: i64,
    pub py_frame_ptr: u64,
    pub syscall_kind: u8,
    pub enforcement_action: u8,
    pub _pad: [u8; 6],
}

/// Syscall discriminants mirrored from `agent_ebpf` (`SYSCALL_*`).
pub const SYSCALL_TCP_CONNECT: u8 = 0;
pub const SYSCALL_OPENAT: u8 = 1;
pub const SYSCALL_EXECVE: u8 = 2;

impl ConnectEvent {
    /// The `syscall_name` field value for this event's `syscall_kind`.
    pub fn syscall_name(&self) -> &'static str {
        match self.syscall_kind {
            SYSCALL_OPENAT => "openat",
            SYSCALL_EXECVE => "execve",
            _ => "tcp_connect",
        }
    }
}

/// Mirror of `agent_ebpf::lsm::AuditEvent`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AuditEvent {
    pub pid: u32,
    pub tgid: u32,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub verdict: u8,
    pub _pad: u8,
    pub timestamp_ns: u64,
}

/// Mirror of `agent_ebpf::PythonFrameEvent`.
pub const PY_FILENAME_MAX: usize = 256;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PythonFrameEvent {
    pub pid: u32,
    pub tgid: u32,
    pub frame_ptr: u64,
    pub filename: [u8; PY_FILENAME_MAX],
    pub filename_len: u32,
    pub timestamp_ns: u64,
}

impl PythonFrameEvent {
    /// Return the filename as a Rust string, trimmed at the first NUL.
    pub fn filename_str(&self) -> &str {
        let len = (self.filename_len as usize).min(PY_FILENAME_MAX);
        let slice = &self.filename[..len];
        // Trim trailing NUL written by bpf_probe_read_user_str.
        let trimmed = match slice.iter().position(|&b| b == 0) {
            Some(idx) => &slice[..idx],
            None => slice,
        };
        core::str::from_utf8(trimmed).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_event_size_is_stable() {
        // If this assertion fires, an ABI mismatch crept in between
        // the BPF struct and its userspace mirror.  Tighten the gate
        // by updating *both* sides.
        assert_eq!(core::mem::size_of::<ConnectEvent>(), 56);
    }

    #[test]
    fn python_frame_filename_trims_nul() {
        let mut buf = [0u8; PY_FILENAME_MAX];
        buf[..5].copy_from_slice(b"hi\0_!");
        let e = PythonFrameEvent {
            pid: 0,
            tgid: 0,
            frame_ptr: 0,
            filename: buf,
            filename_len: 5,
            timestamp_ns: 0,
        };
        assert_eq!(e.filename_str(), "hi");
    }
}
