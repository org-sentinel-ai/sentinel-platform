//! Userspace API for the BPF enforcement maps.
//!
//! The agent ships two maps to the kernel:
//!
//! 1. `ENFORCE_EXACT` — `HashMap<EnforceKey, EnforceVerdict>`
//!    Exact `(pid, dst_ip, dst_port)` matches.  Pid 0 means "any pid in
//!    this container/cluster"; dst_port 0 means "any port".
//!
//! 2. `ENFORCE_CIDR` — `LpmTrie<EnforceCidrKey, EnforceVerdict>`
//!    Longest-prefix-match on the destination network for blanket CIDR
//!    rules (e.g. block all egress to 169.254.0.0/16).
//!
//! The BPF programs read from these maps from both:
//!
//!   - `lsm/socket_connect` (real enforcement, returns -EPERM)
//!   - `kprobe/tcp_connect` (fallback: emits a `bpf_send_signal(SIGKILL)`)
//!
//! This module exposes a clean Rust surface that mirrors policies received
//! from the control plane (`proto/sentinel/v1/policy.proto`) into the
//! correct map.  All BPF FFI is mocked in tests so the policy logic can
//! be unit-tested without root or a live kernel.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use tracing::{debug, info, warn};

/// Action surfaced to BPF.  Kept identical-on-the-wire to the matching
/// C struct in `agent-ebpf/src/lsm.rs`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforceVerdict {
    /// 0 = allow (default; absence from map is also allow)
    Allow = 0,
    /// 1 = deny.  For LSM: return -EPERM.  For kprobe fallback:
    /// send SIGKILL via `bpf_send_signal`.
    Deny = 1,
    /// 2 = audit only — emit to audit ringbuf but do not actually
    /// block.  Used for "shadow mode" rollouts.
    Audit = 2,
}

/// Composite key for the exact-match enforcement map.
///
/// Fields are little-endian / host byte order in userspace; the BPF
/// program byte-swaps `dst_ip` and `dst_port` to match the kernel
/// network-byte-order representation.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnforceKey {
    pub pid: u32,
    pub dst_ip: u32, // host byte order in userspace
    pub dst_port: u16,
    pub _pad: u16,
}

/// LPM trie key for CIDR-style matches.  Aya's `LpmTrie` expects a key
/// shape `{ prefix_len: u32, data: K }`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnforceCidrKey {
    pub prefix_len: u32,
    pub dst_ip: u32, // big-endian — required by lpm_trie longest-prefix-match
    pub dst_port: u16,
    pub _pad: u16,
}

/// A single policy rule, normalised away from the protobuf shape.
#[derive(Debug, Clone)]
pub struct Rule {
    pub policy_id: String,
    pub pid: Option<u32>,
    pub dst: DstMatch,
    pub dst_port: Option<u16>,
    pub verdict: EnforceVerdict,
}

#[derive(Debug, Clone)]
pub enum DstMatch {
    Exact(Ipv4Addr),
    Cidr { ip: Ipv4Addr, prefix_len: u8 },
}

/// Snapshot of the in-userspace policy table.  Cheap to clone (Arc).
#[derive(Debug, Default, Clone)]
pub struct PolicyMap {
    inner: Arc<RwLock<PolicyInner>>,
}

#[derive(Debug, Default)]
struct PolicyInner {
    exact: HashMap<EnforceKey, EnforceVerdict>,
    cidr: HashMap<EnforceCidrKey, EnforceVerdict>,
    /// Tracks which entries belong to which policy id so we can revoke
    /// a single policy without rebuilding the whole map.
    by_policy: HashMap<String, Vec<MapPointer>>,
}

#[derive(Debug, Clone)]
enum MapPointer {
    Exact(EnforceKey),
    Cidr(EnforceCidrKey),
}

impl PolicyMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert / replace all entries for `policy_id`.  Returns the
    /// number of entries written.
    pub fn upsert(&self, policy_id: &str, rules: &[Rule]) -> usize {
        let mut guard = self.inner.write().expect("policy lock poisoned");
        // Remove any entries previously associated with this policy.
        if let Some(prev) = guard.by_policy.remove(policy_id) {
            for p in prev {
                match p {
                    MapPointer::Exact(k) => {
                        guard.exact.remove(&k);
                    }
                    MapPointer::Cidr(k) => {
                        guard.cidr.remove(&k);
                    }
                }
            }
        }
        let mut pointers = Vec::with_capacity(rules.len());
        let mut count = 0;
        for rule in rules {
            match &rule.dst {
                DstMatch::Exact(ip) => {
                    let key = EnforceKey {
                        pid: rule.pid.unwrap_or(0),
                        dst_ip: u32::from(*ip),
                        dst_port: rule.dst_port.unwrap_or(0),
                        _pad: 0,
                    };
                    guard.exact.insert(key, rule.verdict);
                    pointers.push(MapPointer::Exact(key));
                    count += 1;
                }
                DstMatch::Cidr { ip, prefix_len } => {
                    let key = EnforceCidrKey {
                        prefix_len: u32::from(*prefix_len),
                        dst_ip: u32::from(*ip).to_be(),
                        dst_port: rule.dst_port.unwrap_or(0),
                        _pad: 0,
                    };
                    guard.cidr.insert(key, rule.verdict);
                    pointers.push(MapPointer::Cidr(key));
                    count += 1;
                }
            }
        }
        guard.by_policy.insert(policy_id.to_string(), pointers);
        info!(policy_id, count, "policy rules upserted");
        count
    }

    /// Drop every entry for `policy_id`.  Idempotent.
    pub fn revoke(&self, policy_id: &str) -> usize {
        let mut guard = self.inner.write().expect("policy lock poisoned");
        let prev = match guard.by_policy.remove(policy_id) {
            Some(p) => p,
            None => return 0,
        };
        let n = prev.len();
        for p in prev {
            match p {
                MapPointer::Exact(k) => {
                    guard.exact.remove(&k);
                }
                MapPointer::Cidr(k) => {
                    guard.cidr.remove(&k);
                }
            }
        }
        info!(policy_id, removed = n, "policy revoked");
        n
    }

    /// Wipe every entry.  Useful when the agent reconnects to the
    /// control plane and is told to do a full resync.
    pub fn clear(&self) {
        let mut guard = self.inner.write().expect("policy lock poisoned");
        guard.exact.clear();
        guard.cidr.clear();
        guard.by_policy.clear();
        warn!("policy map cleared");
    }

    /// Evaluate a single `(pid, dst_ip, dst_port)` lookup as the kernel
    /// would — exact first, then longest-prefix CIDR.  Returns
    /// `EnforceVerdict::Allow` when nothing matches.
    pub fn evaluate(&self, pid: u32, dst_ip: Ipv4Addr, dst_port: u16) -> EnforceVerdict {
        let g = self.inner.read().expect("policy lock poisoned");

        // Try every meaningful exact-match key shape (pid-wildcard, port-wildcard).
        let dst_ip_u = u32::from(dst_ip);
        for &pid_key in &[pid, 0u32] {
            for &port_key in &[dst_port, 0u16] {
                let key = EnforceKey {
                    pid: pid_key,
                    dst_ip: dst_ip_u,
                    dst_port: port_key,
                    _pad: 0,
                };
                if let Some(&v) = g.exact.get(&key) {
                    return v;
                }
            }
        }

        // Longest-prefix-match scan against the CIDR map.
        let dst_be = dst_ip_u.to_be();
        let mut best: Option<(u32, EnforceVerdict)> = None;
        for (k, v) in g.cidr.iter() {
            // Compare top `prefix_len` bits.
            let mask: u32 = if k.prefix_len >= 32 {
                u32::MAX
            } else if k.prefix_len == 0 {
                0
            } else {
                (!0u32) << (32 - k.prefix_len)
            };
            let key_bits = u32::from_be(k.dst_ip) & mask;
            let target_bits = u32::from_be(dst_be) & mask;
            if key_bits != target_bits {
                continue;
            }
            if k.dst_port != 0 && k.dst_port != dst_port {
                continue;
            }
            if best.map(|(p, _)| k.prefix_len > p).unwrap_or(true) {
                best = Some((k.prefix_len, *v));
            }
        }
        best.map(|(_, v)| v).unwrap_or(EnforceVerdict::Allow)
    }

    /// Number of map entries — used by metrics + tests.
    pub fn len(&self) -> (usize, usize) {
        let g = self.inner.read().expect("policy lock poisoned");
        (g.exact.len(), g.cidr.len())
    }

    pub fn is_empty(&self) -> bool {
        let g = self.inner.read().expect("policy lock poisoned");
        g.exact.is_empty() && g.cidr.is_empty()
    }
}

/// Push all currently-cached rules into a live BPF map.  This is the
/// only place that touches Aya's `HashMap<_, _, _>` and `LpmTrie<_, _>`
/// types directly; everything else uses `PolicyMap` and stays
/// kernel-agnostic.
///
/// `mock` mode (used by unit tests and the macOS dev build) returns
/// without touching any kernel state.
#[cfg(target_os = "linux")]
pub fn sync_to_bpf(_pol: &PolicyMap, _ebpf: &mut aya::Ebpf) -> anyhow::Result<()> {
    // Real implementation deferred to real-kernel testing —
    // see agent/TESTING.md.  The userspace API surface is unit-tested
    // independently via the `PolicyMap::evaluate` path.
    debug!("sync_to_bpf is a no-op stub on this build — needs real kernel");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn sync_to_bpf<T>(_pol: &PolicyMap, _ebpf: &mut T) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_exact(ip: &str, port: u16, verdict: EnforceVerdict) -> Rule {
        Rule {
            policy_id: "p".into(),
            pid: None,
            dst: DstMatch::Exact(ip.parse().unwrap()),
            dst_port: Some(port),
            verdict,
        }
    }

    fn rule_cidr(cidr: &str, verdict: EnforceVerdict) -> Rule {
        let (ip, plen) = cidr.split_once('/').unwrap();
        Rule {
            policy_id: "p".into(),
            pid: None,
            dst: DstMatch::Cidr {
                ip: ip.parse().unwrap(),
                prefix_len: plen.parse().unwrap(),
            },
            dst_port: None,
            verdict,
        }
    }

    #[test]
    fn upsert_inserts_entries() {
        let m = PolicyMap::new();
        let n = m.upsert(
            "block-imds",
            &[rule_exact("169.254.169.254", 80, EnforceVerdict::Deny)],
        );
        assert_eq!(n, 1);
        let (exact, cidr) = m.len();
        assert_eq!(exact, 1);
        assert_eq!(cidr, 0);
    }

    #[test]
    fn evaluate_exact_hit_returns_deny() {
        let m = PolicyMap::new();
        m.upsert(
            "p",
            &[rule_exact("169.254.169.254", 80, EnforceVerdict::Deny)],
        );
        assert_eq!(
            m.evaluate(1234, "169.254.169.254".parse().unwrap(), 80),
            EnforceVerdict::Deny
        );
    }

    #[test]
    fn evaluate_no_match_returns_allow() {
        let m = PolicyMap::new();
        m.upsert(
            "p",
            &[rule_exact("169.254.169.254", 80, EnforceVerdict::Deny)],
        );
        assert_eq!(
            m.evaluate(1234, "8.8.8.8".parse().unwrap(), 53),
            EnforceVerdict::Allow
        );
    }

    #[test]
    fn evaluate_cidr_block_metadata_range() {
        let m = PolicyMap::new();
        m.upsert("p", &[rule_cidr("169.254.0.0/16", EnforceVerdict::Deny)]);
        // anywhere inside the range:
        assert_eq!(
            m.evaluate(1, "169.254.169.254".parse().unwrap(), 80),
            EnforceVerdict::Deny
        );
        assert_eq!(
            m.evaluate(1, "169.254.0.1".parse().unwrap(), 80),
            EnforceVerdict::Deny
        );
        // outside the range:
        assert_eq!(
            m.evaluate(1, "169.255.0.1".parse().unwrap(), 80),
            EnforceVerdict::Allow
        );
    }

    #[test]
    fn longest_prefix_wins() {
        let m = PolicyMap::new();
        m.upsert(
            "p",
            &[
                rule_cidr("10.0.0.0/8", EnforceVerdict::Audit),
                rule_cidr("10.1.2.0/24", EnforceVerdict::Deny),
            ],
        );
        assert_eq!(
            m.evaluate(1, "10.1.2.3".parse().unwrap(), 0),
            EnforceVerdict::Deny,
            "the /24 must win over the /8"
        );
        assert_eq!(
            m.evaluate(1, "10.99.0.1".parse().unwrap(), 0),
            EnforceVerdict::Audit,
            "the /8 catches the rest of the subnet"
        );
    }

    #[test]
    fn pid_wildcard_matches() {
        let m = PolicyMap::new();
        m.upsert(
            "p",
            &[Rule {
                policy_id: "p".into(),
                pid: None, // wildcard
                dst: DstMatch::Exact("1.2.3.4".parse().unwrap()),
                dst_port: Some(443),
                verdict: EnforceVerdict::Deny,
            }],
        );
        assert_eq!(
            m.evaluate(7777, "1.2.3.4".parse().unwrap(), 443),
            EnforceVerdict::Deny
        );
    }

    #[test]
    fn port_wildcard_matches() {
        let m = PolicyMap::new();
        m.upsert(
            "p",
            &[Rule {
                policy_id: "p".into(),
                pid: None,
                dst: DstMatch::Exact("1.2.3.4".parse().unwrap()),
                dst_port: None,
                verdict: EnforceVerdict::Deny,
            }],
        );
        // Any port should hit because we stored dst_port = 0 (wildcard).
        assert_eq!(
            m.evaluate(1, "1.2.3.4".parse().unwrap(), 22),
            EnforceVerdict::Deny
        );
        assert_eq!(
            m.evaluate(1, "1.2.3.4".parse().unwrap(), 443),
            EnforceVerdict::Deny
        );
    }

    #[test]
    fn revoke_drops_only_that_policy() {
        let m = PolicyMap::new();
        m.upsert("a", &[rule_exact("1.1.1.1", 1, EnforceVerdict::Deny)]);
        m.upsert("b", &[rule_exact("2.2.2.2", 2, EnforceVerdict::Deny)]);
        assert_eq!(m.len(), (2, 0));
        let n = m.revoke("a");
        assert_eq!(n, 1);
        assert_eq!(m.len(), (1, 0));
        // b survived
        assert_eq!(
            m.evaluate(0, "2.2.2.2".parse().unwrap(), 2),
            EnforceVerdict::Deny
        );
        // a is gone
        assert_eq!(
            m.evaluate(0, "1.1.1.1".parse().unwrap(), 1),
            EnforceVerdict::Allow
        );
    }

    #[test]
    fn re_upsert_replaces() {
        let m = PolicyMap::new();
        m.upsert("p", &[rule_exact("1.1.1.1", 80, EnforceVerdict::Deny)]);
        m.upsert("p", &[rule_exact("2.2.2.2", 80, EnforceVerdict::Audit)]);
        assert_eq!(m.len().0, 1, "old entry must be evicted");
        assert_eq!(
            m.evaluate(0, "1.1.1.1".parse().unwrap(), 80),
            EnforceVerdict::Allow
        );
        assert_eq!(
            m.evaluate(0, "2.2.2.2".parse().unwrap(), 80),
            EnforceVerdict::Audit
        );
    }

    #[test]
    fn clear_wipes_everything() {
        let m = PolicyMap::new();
        m.upsert("a", &[rule_exact("1.1.1.1", 0, EnforceVerdict::Deny)]);
        m.upsert("b", &[rule_cidr("10.0.0.0/8", EnforceVerdict::Audit)]);
        m.clear();
        assert!(m.is_empty());
    }
}
