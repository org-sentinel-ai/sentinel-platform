#![no_std]
#![no_main]

//! Sentinel BPF programs.
//!
//! Programs in this binary:
//!   * `sentinel_tcp_connect`         (kprobe)     — observation + fallback enforcement
//!   * `sentinel_python_eval_frame`   (uprobe)     — CPython `_PyEval_EvalFrameDefault`
//!   * `sentinel_node_ip_stash`       (uprobe)     — captures topmost IP for Node frames
//!   * `sentinel_task_exit`           (tracepoint) — cache invalidation
//!   * `sentinel_lsm_socket_connect`  (lsm)        — block primitive (see `lsm.rs`)
//!
//! Verifier discipline:
//!   * No unbounded loops — `bpf_probe_read_user_str` caps reads via `PATH_MAX`.
//!   * No kernel allocation — all events go via reserved ringbuf slots.
//!   * Per-event work capped at <100 instructions; the heavy lifting is
//!     done in userspace (DWARF / interpreter struct walking).

pub mod lsm;
pub mod xdp;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_probe_read_kernel, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes, bpf_send_signal,
    },
    macros::{kprobe, map, tracepoint, uprobe},
    maps::{Array, HashMap, RingBuf, StackTrace},
    programs::{ProbeContext, TracePointContext},
};
use aya_log_ebpf::info;

/// Maximum length for the captured python filename string.  Bounded by
/// the BPF verifier to keep stack usage predictable.
pub const PY_FILENAME_MAX: usize = 256;

/// `ConnectEvent` is what userspace reads from `CONNECT_EVENTS`.  This
/// shape is mirrored verbatim in `agent::events::ConnectEvent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub pid: u32,
    pub tgid: u32,
    pub dst_ip: u32,   // network byte order
    pub dst_port: u16, // network byte order
    pub family: u16,
    pub timestamp_ns: u64,
    /// Top-of-stack userspace instruction pointer at the time of the
    /// kprobe.  Used by the Node.js perf-map resolver in userspace.
    /// 0 when unavailable.
    pub user_ip: u64,
    /// Kernel-assigned id into `STACK_TRACES` for the userspace call stack
    /// captured at syscall time, or -1 on failure. Userspace walks the frames
    /// to find the first application-package frame — the top frame is libc /
    /// the language runtime, not the package that triggered the syscall.
    pub stack_id: i64,
    /// The most-recent CPython `_PyInterpreterFrame*` for this tgid (read from
    /// `PYTHON_LAST_FRAME`), or 0. Lets userspace resolve the Python call site
    /// that issued the syscall — Python doesn't use the native stack walk.
    pub py_frame_ptr: u64,
    /// Which syscall produced this event: 0 = tcp_connect, 1 = openat,
    /// 2 = execve. Userspace maps this to the `syscall_name` field.
    pub syscall_kind: u8,
    /// Whether enforcement actually fired for this event:
    ///   0 = none, 1 = SIGKILL fallback, 2 = LSM -EPERM (observed via audit ringbuf)
    pub enforcement_action: u8,
    pub _pad: [u8; 6],
}

pub const SYSCALL_TCP_CONNECT: u8 = 0;
pub const SYSCALL_OPENAT: u8 = 1;
pub const SYSCALL_EXECVE: u8 = 2;

/// PythonFrameEvent emitted by the `_PyEval_EvalFrameDefault` uprobe.
/// We capture the raw `PyFrameObject *` (so userspace can decode the
/// full chain) and a bounded snapshot of `co_filename` for fast-path
/// attribution.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PythonFrameEvent {
    pub pid: u32,
    pub tgid: u32,
    pub frame_ptr: u64,
    /// Bounded snapshot of the source filename — may be empty if the
    /// PyUnicode discriminator is not compact-ASCII (in which case the
    /// userspace walker reads /proc/<pid>/mem).
    pub filename: [u8; PY_FILENAME_MAX],
    pub filename_len: u32,
    pub timestamp_ns: u64,
}

#[map]
pub static CONNECT_EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

#[map]
pub static PYTHON_FRAMES: RingBuf = RingBuf::with_byte_size(1 * 1024 * 1024, 0);

/// Userspace call stacks captured at syscall time via a frame-pointer walk
/// (`bpf_get_stackid` with `BPF_F_USER_STACK`). Each event carries the
/// returned `stack_id`; userspace reads back the IP array to resolve the
/// application-package frame. Sized for many distinct concurrent stacks.
#[map]
pub static STACK_TRACES: StackTrace = StackTrace::with_max_entries(16384, 0);

/// Per-cpu config map populated by userspace at boot.  Index 0 holds a
/// bitflag describing which enforcement primitives are live:
///   bit 0: any enforcement enabled
///   bit 1: LSM available (do not invoke kprobe-side SIGKILL fallback)
#[map]
pub static AGENT_CONFIG: Array<u32> = Array::with_max_entries(4, 0);

/// `(tgid -> last python frame)` — used to associate a `tcp_connect`
/// event with the most-recent Python frame on the same thread.  Tiny
/// fixed-size table; the agent rotates entries on cache pressure.
#[map]
pub static PYTHON_LAST_FRAME: HashMap<u32, u64> = HashMap::with_max_entries(4096, 0);

const CFG_ENFORCEMENT_ENABLED: u32 = 1 << 0;
const CFG_LSM_AVAILABLE: u32 = 1 << 1;

#[inline(always)]
fn config_flags() -> u32 {
    AGENT_CONFIG.get(0).copied().unwrap_or(0)
}

// =====================================================================
// kprobe on tcp_connect — universal observation entrypoint.
// =====================================================================

#[kprobe]
pub fn sentinel_tcp_connect(ctx: ProbeContext) -> u32 {
    match try_sentinel_tcp_connect(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

#[inline(always)]
fn try_sentinel_tcp_connect(ctx: ProbeContext) -> Result<u32, u32> {
    let sk: *mut core::ffi::c_void = match ctx.arg(0) {
        Some(p) => p,
        None => return Ok(0),
    };
    if sk.is_null() {
        return Ok(0);
    }

    // struct sock layout via CO-RE / BTF (offsets stable on x86_64 6.x kernels
    // — for older kernels the userspace agent feature-flags the offset map).
    let family: u16 = unsafe {
        bpf_probe_read_kernel((sk as *const u8).add(16) as *const u16).map_err(|_| 1u32)?
    };
    if family != 2 {
        // AF_INET only — AF_INET6 has a different daddr offset and is
        // gated to a separate program (deferred to Phase 6).
        return Ok(0);
    }
    let daddr: u32 = unsafe {
        bpf_probe_read_kernel((sk as *const u8).add(112) as *const u32).map_err(|_| 1u32)?
    };
    let dport: u16 = unsafe {
        bpf_probe_read_kernel((sk as *const u8).add(116) as *const u16).map_err(|_| 1u32)?
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid & 0xFFFFFFFF) as u32;
    let tgid = (pid_tgid >> 32) as u32;

    let flags = config_flags();
    let enforcement_on = (flags & CFG_ENFORCEMENT_ENABLED) != 0;
    let lsm_on = (flags & CFG_LSM_AVAILABLE) != 0;

    let mut action: u8 = 0;

    // Kprobe-fallback enforcement: only fire SIGKILL when (a)
    // enforcement is enabled *and* (b) the LSM hook is *not* loaded
    // (otherwise the LSM has already vetoed the connection and SIGKILL
    // would double-kill the task on a syscall that already returned
    // -EPERM).
    //
    // We do not implement a full map lookup here — the kprobe fallback
    // intentionally relies on the *same* `ENFORCE_EXACT` map populated
    // by userspace for the LSM program.  If the map matches the
    // current connect, we kill.  See `agent/agent-ebpf/src/lsm.rs` for
    // the verdict ABI.
    if enforcement_on && !lsm_on {
        let dst_ip_host = u32::from_be(daddr);
        let dst_port_host = u16::from_be(dport);
        let key = lsm::EnforceKey {
            pid,
            dst_ip: dst_ip_host,
            dst_port: dst_port_host,
            _pad: 0,
        };
        let verdict = unsafe { lsm::ENFORCE_EXACT.get(&key).copied() };
        if let Some(v) = verdict {
            if v == lsm::VERDICT_DENY {
                // Fallback documented in PRD §2.4: kernels without
                // CONFIG_BPF_LSM cannot return -EPERM from a hook, so
                // we instead send SIGKILL to the offending task.
                const SIGKILL: u32 = 9;
                let _ = unsafe { bpf_send_signal(SIGKILL) };
                action = 1;
            }
        }
    }

    // Reach into the per-thread frame cache to attach Python attribution.
    let py_frame_ptr = unsafe { PYTHON_LAST_FRAME.get(&tgid).copied() }.unwrap_or(0);

    // Capture the userspace call stack so userspace can walk past libc / the
    // language runtime to the application-package frame. BPF_F_USER_STACK = 1<<8.
    // -1 on failure is verifier-safe and tells userspace there is no stack.
    const BPF_F_USER_STACK: u64 = 256;
    let stack_id = unsafe { STACK_TRACES.get_stackid(&ctx, BPF_F_USER_STACK) }.unwrap_or(-1);

    if let Some(mut entry) = CONNECT_EVENTS.reserve::<ConnectEvent>(0) {
        let event = ConnectEvent {
            pid,
            tgid,
            dst_ip: daddr,
            dst_port: dport,
            family,
            timestamp_ns: 0,
            user_ip: 0, // superseded by stack_id; kept for ABI/back-compat
            stack_id,
            py_frame_ptr,
            syscall_kind: SYSCALL_TCP_CONNECT,
            enforcement_action: action,
            _pad: [0; 6],
        };
        entry.write(event);
        entry.submit(0);
    }

    let octets = daddr.to_be_bytes();
    info!(
        &ctx,
        "tcp_connect: pid={} dst={}.{}.{}.{}:{} action={}",
        pid,
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        u16::from_be(dport) as u32,
        action as u32,
    );

    Ok(0)
}

// =====================================================================
// kprobe on do_sys_openat2 — file-open observation (FILE_WRITE lane).
// Captures the userspace stack so the same frame-walk attributes the
// open to the application package. A kprobe (not a tracepoint) so it
// attaches without a mounted tracefs.
// =====================================================================

#[kprobe]
pub fn sentinel_openat(ctx: ProbeContext) -> u32 {
    match try_sentinel_openat(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

#[inline(always)]
fn try_sentinel_openat(ctx: ProbeContext) -> Result<u32, u32> {
    // Only attribute WRITE-intent opens (the FILE_WRITE lane). openat fires on
    // every file read system-wide (~thousands/sec) — emitting them all floods
    // the ringbuf and drops the events we care about. do_sys_openat2's 3rd arg
    // is `struct open_how *how`; its first u64 is `flags`. O_ACCMODE = 3
    // (RDONLY=0/WRONLY=1/RDWR=2), O_CREAT = 0x40.
    let how: *const u8 = match ctx.arg::<*const u8>(2) {
        Some(p) => p,
        None => return Ok(0),
    };
    let flags: u64 = match unsafe { bpf_probe_read_kernel(how as *const u64) } {
        Ok(f) => f,
        Err(_) => return Ok(0),
    };
    if (flags & 3) == 0 && (flags & 0x40) == 0 {
        return Ok(0); // read-only open — ignore
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid & 0xFFFFFFFF) as u32;
    let tgid = (pid_tgid >> 32) as u32;

    const BPF_F_USER_STACK: u64 = 256;
    let stack_id = unsafe { STACK_TRACES.get_stackid(&ctx, BPF_F_USER_STACK) }.unwrap_or(-1);
    let py_frame_ptr = unsafe { PYTHON_LAST_FRAME.get(&tgid).copied() }.unwrap_or(0);

    if let Some(mut entry) = CONNECT_EVENTS.reserve::<ConnectEvent>(0) {
        let event = ConnectEvent {
            pid,
            tgid,
            dst_ip: 0,
            dst_port: 0,
            family: 0,
            timestamp_ns: 0,
            user_ip: 0,
            stack_id,
            py_frame_ptr,
            syscall_kind: SYSCALL_OPENAT,
            enforcement_action: 0,
            _pad: [0; 6],
        };
        entry.write(event);
        entry.submit(0);
    }
    Ok(0)
}

// =====================================================================
// uprobe on _PyEval_EvalFrameDefault — captures (pid, frame_ptr) and a
// bounded snapshot of co_filename for the hot path.
// =====================================================================

#[uprobe]
pub fn sentinel_python_eval_frame(ctx: ProbeContext) -> u32 {
    match try_python_eval_frame(ctx) {
        Ok(_) => 0,
        Err(_) => 1,
    }
}

#[inline(always)]
fn try_python_eval_frame(ctx: ProbeContext) -> Result<(), i64> {
    // CPython 3.11+ signature: PyObject *_PyEval_EvalFrameDefault(
    //                            PyThreadState *tstate,
    //                            _PyInterpreterFrame *frame,
    //                            int throwflag)
    // arg(1) is the frame pointer — exactly what we want.
    let frame_ptr: u64 = ctx.arg::<u64>(1).ok_or(1i64)?;
    if frame_ptr == 0 {
        return Ok(());
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid & 0xFFFFFFFF) as u32;
    let tgid = (pid_tgid >> 32) as u32;

    // Stash so the tcp_connect kprobe can pick it up.
    // `HashMap::insert` is safe in aya-ebpf 0.1+ — it returns
    // Result<(), i64>; we ignore the result.
    let _ = PYTHON_LAST_FRAME.insert(&tgid, &frame_ptr, 0);

    // CPython 3.11 layout (offsets verified empirically against python:3.11):
    //   _PyInterpreterFrame (the arg to _PyEval_EvalFrameDefault):
    //     +0x20  f_code    (PyCodeObject*)   — +0x28 is frame_obj, lazily NULL
    //   PyCodeObject:
    //     +0x70  co_filename (PyObject*  -> PyASCIIObject)
    //   PyASCIIObject:
    //     +0x10  length     (Py_ssize_t)
    //     +0x18  hash
    //     +0x20  state      (u8: kind + compact + ascii bits)
    //     compact-ASCII payload starts at +0x30 (3.11 PyASCIIObject has a wstr)
    //
    // Offsets are version-dependent; userspace verifies them via /proc/mem.
    // For the BPF fast path we attempt the 3.11 layout and bail on
    // probe-read failure (userspace falls back to /proc/<pid>/mem).
    //
    // NB: the frame lives in the *user* address space of the Python
    // process, so we use bpf_probe_read_user, not bpf_probe_read_kernel.
    let f_code: u64 =
        match unsafe { bpf_probe_read_user((frame_ptr as *const u8).add(0x20) as *const u64) } {
            Ok(v) => v,
            Err(_) => 0,
        };
    let co_filename: u64 = if f_code != 0 {
        unsafe { bpf_probe_read_user((f_code as *const u8).add(0x70) as *const u64) }.unwrap_or(0)
    } else {
        0
    };

    // Reserve the ring-buf entry FIRST, then write each field directly
    // into its backing memory through a raw pointer.  This avoids both
    // the ~256 B stack buffer `filename_buf` and the ~288 B struct
    // temporary `PythonFrameEvent` that together exceed the 512 B BPF
    // stack limit.
    if let Some(mut entry) = PYTHON_FRAMES.reserve::<PythonFrameEvent>(0) {
        let ptr = entry.as_mut_ptr();

        // --- scalar fields (no large stack allocation) ---
        unsafe {
            core::ptr::addr_of_mut!((*ptr).pid).write(pid);
            core::ptr::addr_of_mut!((*ptr).tgid).write(tgid);
            core::ptr::addr_of_mut!((*ptr).frame_ptr).write(frame_ptr);
            core::ptr::addr_of_mut!((*ptr).timestamp_ns).write(0u64);
            core::ptr::addr_of_mut!((*ptr).filename_len).write(0u32);
        }

        // --- filename read directly into the reserved entry ---
        if co_filename != 0 {
            let payload = co_filename + 0x30;
            unsafe {
                // Build the destination slice directly from the raw entry
                // pointer. Indexing `(*ptr).filename[..]` would create an
                // implicit autoref through a raw-pointer deref (a hard error on
                // current nightly); from_raw_parts_mut avoids that and still
                // points at the ring-buf memory (no 256-byte stack copy). The
                // kernel helper zero-pads beyond the NUL, fully initializing it.
                let fname = core::slice::from_raw_parts_mut(
                    core::ptr::addr_of_mut!((*ptr).filename) as *mut u8,
                    PY_FILENAME_MAX,
                );
                match bpf_probe_read_user_str_bytes(payload as *const u8, fname) {
                    Ok(n) => {
                        core::ptr::addr_of_mut!((*ptr).filename_len).write(n.len() as u32);
                    }
                    Err(_) => {
                        // Probe read failed — zero the filename so we
                        // never submit uninitialised ring-buf memory.
                        core::ptr::write_bytes(
                            core::ptr::addr_of_mut!((*ptr).filename[0]) as *mut u8,
                            0u8,
                            PY_FILENAME_MAX,
                        );
                    }
                }
            }
        } else {
            unsafe {
                core::ptr::write_bytes(
                    core::ptr::addr_of_mut!((*ptr).filename[0]) as *mut u8,
                    0u8,
                    PY_FILENAME_MAX,
                );
            }
        }

        entry.submit(0);
    }
    Ok(())
}

// =====================================================================
// tracepoint on sched:sched_process_exit — cache invalidation hook.
// =====================================================================

#[tracepoint]
pub fn sentinel_task_exit(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    // SAFETY: `HashMap::remove` is `unsafe` in aya-ebpf because it
    // touches a kernel map; we have no synchronisation guarantees but
    // the worst case is a single dropped entry, which is the goal.
    let _ = unsafe { PYTHON_LAST_FRAME.remove(&tgid) };
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
