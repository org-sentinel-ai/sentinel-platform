//! XDP NIC ingress for DDoS / IP-block enforcement.
//!
//! Loaded conditionally when `AgentConfig.enable_xdp == true`.
//! Verifier discipline:
//!   * No loops — single-pass header parse.
//!   * No kernel allocation — map lookups only.
//!   * Bounded work: one LPM trie lookup + one stats update per packet.

use aya_ebpf::{
    macros::{map, xdp},
    maps::{lpm_trie::Key, HashMap, LpmTrie},
    programs::XdpContext,
};
use aya_log_ebpf::info;
use core::mem;

const ETH_P_IP: u16 = 0x0800;
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

/// Blocked source IPs / CIDRs.  Value is non-zero when present.
/// Keyed by `Key<u32>` (prefix length + the 4 address bytes) — the same
/// on-wire layout the userspace side writes (agent/src/xdp.rs).
#[map]
pub static IP_BLOCKLIST: LpmTrie<u32, u8> = LpmTrie::with_max_entries(1024, 0);

/// Index 0 = dropped, index 1 = passed.
#[map]
pub static XDP_STATS: HashMap<u32, u64> = HashMap::with_max_entries(2, 0);

const STAT_DROPPED: u32 = 0;
const STAT_PASSED: u32 = 1;

#[repr(C)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    ether_type: u16,
}

#[repr(C)]
struct Ipv4Hdr {
    version_ihl: u8,
    tos: u8,
    total_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    checksum: u16,
    src_addr: u32,
    dst_addr: u32,
}

#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let ptr = start + offset;
    if ptr + mem::size_of::<T>() > end {
        return Err(());
    }
    Ok(ptr as *const T)
}

#[inline(always)]
fn bump_stat(idx: u32) {
    unsafe {
        let val = XDP_STATS.get(&idx).copied().unwrap_or(0);
        let _ = XDP_STATS.insert(&idx, &(val.wrapping_add(1)), 0);
    }
}

#[xdp]
pub fn sentinel_xdp_ingress(ctx: XdpContext) -> u32 {
    match try_sentinel_xdp_ingress(ctx) {
        Ok(ret) => ret,
        Err(_) => XDP_PASS,
    }
}

#[inline(always)]
fn try_sentinel_xdp_ingress(ctx: XdpContext) -> Result<u32, u32> {
    let ethhdr = unsafe { ptr_at::<EthHdr>(&ctx, 0).map_err(|_| 1u32)? };
    let eth_type = unsafe { (*ethhdr).ether_type };
    if u16::from_be(eth_type) != ETH_P_IP {
        return Ok(XDP_PASS);
    }

    let iphdr = unsafe { ptr_at::<Ipv4Hdr>(&ctx, mem::size_of::<EthHdr>()).map_err(|_| 1u32)? };
    let src_addr = unsafe { (*iphdr).src_addr };

    // /32 host lookup: prefix length 32 over the 4 source-address bytes.
    let key = Key::new(32, src_addr);

    let blocked = unsafe { IP_BLOCKLIST.get(&key) }.is_some();
    if blocked {
        bump_stat(STAT_DROPPED);
        info!(&ctx, "XDP_DROP src={:x}", u32::from_be(src_addr));
        Ok(XDP_DROP)
    } else {
        bump_stat(STAT_PASSED);
        Ok(XDP_PASS)
    }
}
