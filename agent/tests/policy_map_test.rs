//! Userspace tests for the BPF enforcement-map facade.
//!
//! The actual kernel-side map is mocked here as an in-memory HashMap
//! inside `PolicyMap`; the assertions exercise the *evaluation* logic
//! (longest-prefix match, pid / port wildcards, policy revocation)
//! that the BPF program will then enforce in-kernel.

use sentinel_agent::policy_map::{DstMatch, EnforceVerdict, PolicyMap, Rule};
use std::net::Ipv4Addr;

fn mk_rule_exact(ip: &str, port: Option<u16>, pid: Option<u32>, v: EnforceVerdict) -> Rule {
    Rule {
        policy_id: "p".into(),
        pid,
        dst: DstMatch::Exact(ip.parse().unwrap()),
        dst_port: port,
        verdict: v,
    }
}

fn mk_rule_cidr(cidr: &str, port: Option<u16>, v: EnforceVerdict) -> Rule {
    let (ip, plen) = cidr.split_once('/').unwrap();
    Rule {
        policy_id: "p".into(),
        pid: None,
        dst: DstMatch::Cidr {
            ip: ip.parse().unwrap(),
            prefix_len: plen.parse().unwrap(),
        },
        dst_port: port,
        verdict: v,
    }
}

#[test]
fn deny_imds_classic_scenario() {
    // The canonical SSRF block: deny 169.254.169.254:80 from any pid.
    let m = PolicyMap::new();
    m.upsert(
        "block-imds",
        &[mk_rule_exact(
            "169.254.169.254",
            Some(80),
            None,
            EnforceVerdict::Deny,
        )],
    );

    // From a random pid:
    assert_eq!(
        m.evaluate(1234, "169.254.169.254".parse::<Ipv4Addr>().unwrap(), 80),
        EnforceVerdict::Deny
    );
    // Different port to same host — must allow.
    assert_eq!(
        m.evaluate(1234, "169.254.169.254".parse::<Ipv4Addr>().unwrap(), 443),
        EnforceVerdict::Allow
    );
}

#[test]
fn deny_entire_metadata_cidr() {
    let m = PolicyMap::new();
    m.upsert(
        "block-metadata-range",
        &[mk_rule_cidr("169.254.0.0/16", None, EnforceVerdict::Deny)],
    );

    for ip in ["169.254.169.254", "169.254.0.1", "169.254.255.255"] {
        assert_eq!(
            m.evaluate(1, ip.parse().unwrap(), 80),
            EnforceVerdict::Deny,
            "ip {} must be denied",
            ip
        );
    }
    // Just outside the /16:
    assert_eq!(
        m.evaluate(1, "169.255.0.1".parse().unwrap(), 80),
        EnforceVerdict::Allow
    );
}

#[test]
fn allow_exception_inside_a_deny_cidr() {
    let m = PolicyMap::new();
    // Audit everything from 10/8 but explicitly allow 10.1.0.0/16.
    m.upsert(
        "broad-audit",
        &[mk_rule_cidr("10.0.0.0/8", None, EnforceVerdict::Audit)],
    );
    m.upsert(
        "allow-internal",
        &[mk_rule_cidr("10.1.0.0/16", None, EnforceVerdict::Allow)],
    );
    assert_eq!(
        m.evaluate(1, "10.1.2.3".parse().unwrap(), 80),
        EnforceVerdict::Allow,
        "longest-prefix match wins"
    );
    assert_eq!(
        m.evaluate(1, "10.99.0.1".parse().unwrap(), 80),
        EnforceVerdict::Audit
    );
}

#[test]
fn pid_specific_rule_wins_over_pid_wildcard() {
    let m = PolicyMap::new();
    // Two rules, same dst, different pid scope.
    m.upsert(
        "global-deny",
        &[mk_rule_exact(
            "8.8.8.8",
            Some(53),
            None,
            EnforceVerdict::Deny,
        )],
    );
    // Pid-scoped Audit override.
    m.upsert(
        "scoped-audit",
        &[mk_rule_exact(
            "8.8.8.8",
            Some(53),
            Some(4242),
            EnforceVerdict::Audit,
        )],
    );
    // pid=4242 — must hit the scoped rule:
    assert_eq!(
        m.evaluate(4242, "8.8.8.8".parse().unwrap(), 53),
        EnforceVerdict::Audit
    );
    // pid=other — falls through to the global Deny:
    assert_eq!(
        m.evaluate(9999, "8.8.8.8".parse().unwrap(), 53),
        EnforceVerdict::Deny
    );
}

#[test]
fn revoke_removes_only_named_policy() {
    let m = PolicyMap::new();
    m.upsert(
        "a",
        &[mk_rule_exact(
            "1.1.1.1",
            Some(80),
            None,
            EnforceVerdict::Deny,
        )],
    );
    m.upsert(
        "b",
        &[mk_rule_exact(
            "2.2.2.2",
            Some(80),
            None,
            EnforceVerdict::Deny,
        )],
    );

    assert_eq!(m.len(), (2, 0));
    assert_eq!(m.revoke("a"), 1);
    assert_eq!(m.len(), (1, 0));
    assert_eq!(
        m.evaluate(0, "1.1.1.1".parse().unwrap(), 80),
        EnforceVerdict::Allow
    );
    assert_eq!(
        m.evaluate(0, "2.2.2.2".parse().unwrap(), 80),
        EnforceVerdict::Deny
    );
}

#[test]
fn clear_wipes_everything() {
    let m = PolicyMap::new();
    m.upsert(
        "a",
        &[mk_rule_exact("1.1.1.1", None, None, EnforceVerdict::Deny)],
    );
    m.upsert(
        "b",
        &[mk_rule_cidr("10.0.0.0/8", None, EnforceVerdict::Audit)],
    );
    m.clear();
    assert!(m.is_empty());
    assert_eq!(
        m.evaluate(0, "1.1.1.1".parse().unwrap(), 80),
        EnforceVerdict::Allow
    );
    assert_eq!(
        m.evaluate(0, "10.5.5.5".parse().unwrap(), 80),
        EnforceVerdict::Allow
    );
}

#[test]
fn re_upserting_same_policy_swaps_entries() {
    let m = PolicyMap::new();
    m.upsert(
        "p",
        &[mk_rule_exact(
            "1.1.1.1",
            Some(80),
            None,
            EnforceVerdict::Deny,
        )],
    );
    // Replace with a different rule under the same policy id.
    m.upsert(
        "p",
        &[mk_rule_exact(
            "2.2.2.2",
            Some(80),
            None,
            EnforceVerdict::Audit,
        )],
    );
    assert_eq!(m.len().0, 1, "old entry must be evicted on re-upsert");
    assert_eq!(
        m.evaluate(0, "1.1.1.1".parse().unwrap(), 80),
        EnforceVerdict::Allow,
        "old rule no longer matches"
    );
    assert_eq!(
        m.evaluate(0, "2.2.2.2".parse().unwrap(), 80),
        EnforceVerdict::Audit,
        "new rule is live"
    );
}

#[test]
fn port_wildcard_matches_any_port() {
    let m = PolicyMap::new();
    m.upsert(
        "p",
        &[mk_rule_exact("1.2.3.4", None, None, EnforceVerdict::Deny)],
    );
    for p in [22u16, 80, 443, 8080] {
        assert_eq!(
            m.evaluate(0, "1.2.3.4".parse().unwrap(), p),
            EnforceVerdict::Deny,
            "port {} must match the wildcard",
            p
        );
    }
}

#[test]
fn unknown_destination_defaults_to_allow() {
    let m = PolicyMap::new();
    // No rules at all.
    assert_eq!(
        m.evaluate(123, "1.2.3.4".parse().unwrap(), 80),
        EnforceVerdict::Allow
    );
}
