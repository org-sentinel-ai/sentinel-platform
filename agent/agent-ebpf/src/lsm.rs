//! BPF LSM `socket_connect` enforcement.
//!
//! Loaded as a separate program (`sentinel_lsm_connect`) so the agent
//! can attach it conditionally — if the kernel lacks `CONFIG_BPF_LSM`
//! the load will fail and userspace falls back to the `tcp_connect`
//! kprobe + `bpf_send_signal(SIGKILL)` path implemented in `main.rs`.
//!
//! Verifier discipline:
//!   * No loops.  Map lookups only.
//!   * No kernel allocation — all keys are stack-allocated.
//!   * Per-event work is bounded to two map lookups + one ringbuf reservation.
//!
//! Wire format must stay in sync with `agent/src/policy_map.rs`:
//!   * `EnforceKey`     mirrors `policy_map::EnforceKey`
//!   * `EnforceVerdict` mirrors `policy_map::EnforceVerdict`
//!
//! NOTE: This file is `#[cfg]`-gated to `target_os = "linux"` at the
//! crate root in `main.rs`.  When compiled for `bpfel-unknown-none`
//! (the BPF target) it is always included; we use `cfg(target_arch =
//! "bpf")` to detect that environment because `target_os` is `none`.

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{lsm, map},
    maps::{lpm_trie::Key, HashMap, LpmTrie, RingBuf},
    programs::LsmContext,
};
use aya_log_ebpf::info;

/// Mirrors `policy_map::EnforceKey` (host byte order in userspace; we
/// byte-swap when reading from the kernel's sock buffers).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EnforceKey {
    pub pid: u32,
    pub dst_ip: u32, // host byte order
    pub dst_port: u16,
    pub _pad: u16,
}

/// LPM trie key: `{ prefix_len: u32, data... }` is the standard Aya
/// layout for `LpmTrie`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EnforceCidrKey {
    pub prefix_len: u32,
    pub dst_ip: u32, // big-endian
    pub dst_port: u16,
    pub _pad: u16,
}

/// Verdict — kept ABI-stable with `policy_map::EnforceVerdict`.
pub const VERDICT_ALLOW: u8 = 0;
pub const VERDICT_DENY: u8 = 1;
pub const VERDICT_AUDIT: u8 = 2;

/// Exact-match enforcement map populated by userspace.
#[map]
pub static ENFORCE_EXACT: HashMap<EnforceKey, u8> = HashMap::with_max_entries(8192, 0);

/// CIDR-match enforcement map.
#[map]
pub static ENFORCE_CIDR: LpmTrie<EnforceCidrKey, u8> =
    LpmTrie::with_max_entries(1024, 0);

/// Separate ringbuf so userspace can surface *blocked* events distinctly
/// from observation-only events (`CONNECT_EVENTS`).
#[map]
pub static AUDIT_EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Audit event written to `AUDIT_EVENTS` on every DENY or AUDIT verdict.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AuditEvent {
    pub pid: u32,
    pub tgid: u32,
    pub dst_ip: u32,
    pub dst_port: u16,
    pub verdict: u8,
    pub _pad: u8,
    pub timestamp_ns: u64,
}

/// `lsm/socket_connect` — the verifier guarantees this fires for every
/// `connect(2)` reaching the LSM layer.  Returning `-EPERM` (-1) blocks
/// the connection at the kernel before the socket transitions to the
/// connecting state.
///
/// Argument shape (from include/linux/lsm_hooks.h):
///   int (*socket_connect)(struct socket *sock,
///                         struct sockaddr *address,
///                         int addrlen);
#[lsm(hook = "socket_connect")]
pub fn sentinel_lsm_socket_connect(ctx: LsmContext) -> i32 {
    match try_lsm_socket_connect(ctx) {
        Ok(v) => v,
        Err(_) => 0, // allow on probe error — fail-open by design
    }
}

#[inline(always)]
fn try_lsm_socket_connect(ctx: LsmContext) -> Result<i32, i64> {
    let address: *const u8 = unsafe { ctx.arg(1) };
    if address.is_null() {
        return Ok(0);
    }

    // struct sockaddr_in:
    //   sa_family at offset 0 (u16)
    //   sin_port  at offset 2 (be16)
    //   sin_addr  at offset 4 (be32)
    let family: u16 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_kernel(address as *const u16).map_err(|_| 1i64)?
    };
    if family != 2 /* AF_INET */ {
        return Ok(0);
    }
    let dport_be: u16 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_kernel((address as *const u8).add(2) as *const u16)
            .map_err(|_| 1i64)?
    };
    let daddr_be: u32 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_kernel((address as *const u8).add(4) as *const u32)
            .map_err(|_| 1i64)?
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid & 0xFFFFFFFF) as u32;
    let tgid = (pid_tgid >> 32) as u32;

    let dst_ip_host = u32::from_be(daddr_be);
    let dst_port_host = u16::from_be(dport_be);

    // Lookup ordering matches userspace `PolicyMap::evaluate`:
    //   (pid, ip, port) -> (pid, ip, 0) -> (0, ip, port) -> (0, ip, 0)
    //   -> CIDR LPM
    let verdict = lookup_exact(pid, dst_ip_host, dst_port_host)
        .or_else(|| lookup_exact(pid, dst_ip_host, 0))
        .or_else(|| lookup_exact(0, dst_ip_host, dst_port_host))
        .or_else(|| lookup_exact(0, dst_ip_host, 0))
        .or_else(|| lookup_cidr(dst_ip_host, dst_port_host))
        .unwrap_or(VERDICT_ALLOW);

    if verdict == VERDICT_ALLOW {
        return Ok(0);
    }

    // Audit ringbuf write — bounded, no loop.
    if let Some(mut entry) = AUDIT_EVENTS.reserve::<AuditEvent>(0) {
        let evt = AuditEvent {
            pid,
            tgid,
            dst_ip: daddr_be,
            dst_port: dport_be,
            verdict,
            _pad: 0,
            timestamp_ns: 0,
        };
        entry.write(evt);
        entry.submit(0);
    }

    info!(
        &ctx,
        "lsm/socket_connect blocked pid={} verdict={}",
        pid,
        verdict as u32
    );

    if verdict == VERDICT_DENY {
        // -EPERM is encoded as -1 in the LSM verdict ABI.
        return Ok(-1);
    }
    // AUDIT-only: allow but emit.
    Ok(0)
}

#[inline(always)]
fn lookup_exact(pid: u32, dst_ip: u32, dst_port: u16) -> Option<u8> {
    let key = EnforceKey {
        pid,
        dst_ip,
        dst_port,
        _pad: 0,
    };
    unsafe { ENFORCE_EXACT.get(&key).copied() }
}

#[inline(always)]
fn lookup_cidr(dst_ip_host: u32, dst_port: u16) -> Option<u8> {
    // `LpmTrie` with `prefix_len = 32 + 16 == 48` requests the longest
    // possible match; the kernel walks the trie down to the deepest
    // matching prefix.  Userspace stores keys in big-endian.
    let key = EnforceCidrKey {
        prefix_len: 48,
        dst_ip: dst_ip_host.to_be(),
        dst_port,
        _pad: 0,
    };
    // aya 0.13's LpmTrie::get takes &Key<K>; prefix_len 48 = 32 (IPv4) + 16
    // (port) as documented above. The userspace sync (policy_map::sync_to_bpf)
    // is still a stub, so this key shape is the canonical one to match when it
    // is implemented.
    unsafe { ENFORCE_CIDR.get(&Key::new(48, key)).copied() }
}

// The kprobe-fallback enforcement helper (bpf_send_signal(SIGKILL))
// is invoked directly from the tcp_connect kprobe in main.rs.
// Documented in PRD §2.4: "syscall block fallback via
// `bpf_send_signal(SIGKILL)` on older kernels without CONFIG_BPF_LSM".

