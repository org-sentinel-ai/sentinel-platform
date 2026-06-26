//! XDP NIC ingress manager for DDoS / IP-block enforcement.
//!
//! Linux-only; macOS compiles a no-op stub.

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use tracing::{info, warn};

/// XDP blocklist key — documents the BPF-side `bpf_lpm_trie_key` layout
/// (`{ prefix_len, addr }`). aya 0.13 models the LPM key as `Key<u32>`
/// (a prefix length plus the 4 address bytes), which has the identical
/// on-wire layout, so the typed maps below use `Key<u32>` directly. This
/// struct is retained as the ABI reference for the BPF side.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct Ipv4LpmKey {
    pub prefix_len: u32,
    pub addr: u32,
}

/// Per-direction stats index.
pub const STAT_DROPPED: u32 = 0;
pub const STAT_PASSED: u32 = 1;

// =====================================================================
// Linux implementation
// =====================================================================

#[cfg(target_os = "linux")]
pub struct XdpManager {
    iface: String,
}

#[cfg(target_os = "linux")]
impl XdpManager {
    /// Load the `sentinel_xdp_ingress` program and attach it to `iface`.
    pub fn new(ebpf: &mut aya::Ebpf, iface: &str) -> anyhow::Result<Self> {
        use aya::programs::Xdp;

        let prog: &mut Xdp = ebpf
            .program_mut("sentinel_xdp_ingress")
            .ok_or_else(|| anyhow::anyhow!("sentinel_xdp_ingress program missing"))?
            .try_into()?;
        prog.load()?;
        let _ = prog.attach(iface, aya::programs::xdp::XdpFlags::default())?;
        info!(iface, "attached XDP program");
        Ok(Self {
            iface: iface.to_string(),
        })
    }

    /// Insert a CIDR into the `IP_BLOCKLIST` LPM trie.
    pub fn add_blocklist_entry(&self, ebpf: &mut aya::Ebpf, cidr: &str) -> anyhow::Result<()> {
        use aya::maps::{lpm_trie::Key, LpmTrie};

        let (addr_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("invalid CIDR format: {}", cidr))?;
        let addr: Ipv4Addr = addr_str.parse()?;
        let prefix_len: u32 = prefix_str.parse()?;

        let map = ebpf
            .map_mut("IP_BLOCKLIST")
            .ok_or_else(|| anyhow::anyhow!("IP_BLOCKLIST map missing"))?;
        let mut trie: LpmTrie<_, u32, u8> = LpmTrie::try_from(map)?;

        // Key<u32>::new(prefix_len, addr) has the same on-wire layout as the
        // BPF Ipv4LpmKey { prefix_len, addr }.
        let key = Key::new(prefix_len, u32::from(addr).to_be());
        trie.insert(&key, 1, 0)?;
        info!(cidr, "added XDP blocklist entry");
        Ok(())
    }

    /// Remove a CIDR from the `IP_BLOCKLIST` LPM trie.
    pub fn remove_blocklist_entry(&self, ebpf: &mut aya::Ebpf, cidr: &str) -> anyhow::Result<()> {
        use aya::maps::{lpm_trie::Key, LpmTrie};

        let (addr_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("invalid CIDR format: {}", cidr))?;
        let addr: Ipv4Addr = addr_str.parse()?;
        let prefix_len: u32 = prefix_str.parse()?;

        let map = ebpf
            .map_mut("IP_BLOCKLIST")
            .ok_or_else(|| anyhow::anyhow!("IP_BLOCKLIST map missing"))?;
        let mut trie: LpmTrie<_, u32, u8> = LpmTrie::try_from(map)?;

        let key = Key::new(prefix_len, u32::from(addr).to_be());
        trie.remove(&key)?;
        info!(cidr, "removed XDP blocklist entry");
        Ok(())
    }

    /// Read the `XDP_STATS` map and return `(dropped, passed)`.
    pub fn stats(&self, ebpf: &mut aya::Ebpf) -> anyhow::Result<(u64, u64)> {
        use aya::maps::HashMap;

        let map = ebpf
            .map_mut("XDP_STATS")
            .ok_or_else(|| anyhow::anyhow!("XDP_STATS map missing"))?;
        let stats: HashMap<_, u32, u64> = HashMap::try_from(map)?;

        // aya 0.13: HashMap::get returns the value by value (Result<V>), not
        // Result<&V>, so there is nothing to `.copied()`.
        let dropped = stats.get(&STAT_DROPPED, 0).unwrap_or(0);
        let passed = stats.get(&STAT_PASSED, 0).unwrap_or(0);
        Ok((dropped, passed))
    }

    /// Log current stats at INFO level.
    pub fn log_stats(&self, ebpf: &mut aya::Ebpf) {
        match self.stats(ebpf) {
            Ok((dropped, passed)) => {
                info!(
                    iface = %self.iface,
                    dropped, passed,
                    "XDP stats"
                );
            }
            Err(e) => {
                warn!(error = %e, "failed to read XDP stats");
            }
        }
    }
}

// =====================================================================
// macOS / non-Linux stub
// =====================================================================

#[cfg(not(target_os = "linux"))]
pub struct XdpManager;

#[cfg(not(target_os = "linux"))]
impl XdpManager {
    pub fn new<T, U>(_ebpf: &mut T, _iface: &str) -> anyhow::Result<Self> {
        Ok(Self)
    }

    pub fn add_blocklist_entry<T>(&self, _ebpf: &mut T, _cidr: &str) -> anyhow::Result<()> {
        Ok(())
    }

    pub fn remove_blocklist_entry<T>(&self, _ebpf: &mut T, _cidr: &str) -> anyhow::Result<()> {
        Ok(())
    }

    pub fn stats<T>(&self, _ebpf: &mut T) -> anyhow::Result<(u64, u64)> {
        Ok((0, 0))
    }

    pub fn log_stats<T>(&self, _ebpf: &mut T) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_lpm_key_size_is_stable() {
        // ABI contract with the BPF program — must stay in sync.
        assert_eq!(core::mem::size_of::<Ipv4LpmKey>(), 8);
    }
}
