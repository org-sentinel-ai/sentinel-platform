"""PII / tenant-identifier scrubbing.

The forensics flow forwards a tenant alert envelope to a Tier-2 LLM
(Claude).  Before the payload leaves this process we anonymise every
field a customer might consider sensitive:

  - IP addresses  ->  CIDR class (10.0.1.42 -> 10.0.0.0/8)
                      or  ``PUBLIC_<hash>``  for public addresses.
  - Package names ->  ecosystem prefix preserved; remainder HMAC'd.
  - Pod / service names -> deterministic UUID v5.
  - Env var *values* are dropped; keys are kept.

The scrubber is deterministic: the same tenant + input always maps to
the same scrubbed value, so the LLM can still reason across multiple
events in one envelope.
"""
from __future__ import annotations

import hmac
import hashlib
import ipaddress
import os
import uuid
from typing import Any, Dict


# Stable v5 namespace for derived identifiers.
_SENTINEL_NS = uuid.UUID("c8c2c2c4-7e15-4a1b-bd23-3aa6a9f5e7c1")


def _hmac_key() -> bytes:
    """Return the HMAC key (tenant-scoped in production)."""
    return os.environ.get("ANONYMIZER_HMAC_KEY", "sentinel-dev-anonymizer").encode()


def hash_token(value: str, prefix: str = "tok") -> str:
    """HMAC-SHA256 a value and return ``prefix_<hex16>``."""
    mac = hmac.new(_hmac_key(), value.encode(), hashlib.sha256).hexdigest()
    return f"{prefix}_{mac[:16]}"


def anonymize_ip(ip: str | None) -> str | None:
    """Return a class CIDR for private IPs; ``PUBLIC_<hash>`` otherwise."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "INVALID"
    if isinstance(addr, ipaddress.IPv4Address):
        # AWS IMDS is link-local but worth preserving as a special token.
        # This check must come *before* both is_private and is_link_local,
        # since the IMDS address satisfies both.
        if str(addr) == "169.254.169.254":
            return "IMDS"
        if addr.is_loopback:
            return "127.0.0.0/8"
        if addr.is_link_local:
            return "169.254.0.0/16"
        if addr.is_private:
            # Map to the largest enclosing RFC1918 block.
            for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
                if addr in ipaddress.ip_network(block):
                    return block
            return "PRIVATE"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.is_loopback:
            return "::1/128"
        if addr.is_private:
            return "fc00::/7"
    # Public: bucket by /24 prefix for IPv4, /48 for IPv6, then HMAC.
    if isinstance(addr, ipaddress.IPv4Address):
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    else:
        net = ipaddress.ip_network(f"{ip}/48", strict=False)
    return f"PUBLIC_{hash_token(str(net), prefix='net')[len('net_'):]}"


def anonymize_package(ecosystem: str, name: str) -> str:
    """Keep the ecosystem prefix; hash the bare package name."""
    return f"{ecosystem}:{hash_token(f'{ecosystem}/{name}', prefix='pkg')}"


def anonymize_pod(name: str | None) -> str | None:
    if not name:
        return None
    return f"pod-{uuid.uuid5(_SENTINEL_NS, name)}"


def anonymize_service(name: str) -> str:
    return f"svc-{uuid.uuid5(_SENTINEL_NS, name)}"


def anonymize_envelope(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Walk an alert envelope and return a deep-scrubbed copy.

    The original payload is never mutated.  Unknown keys are passed
    through as-is so the LLM still gets useful context.
    """
    out: Dict[str, Any] = dict(envelope)

    # Strip env-var values, retain keys.
    if isinstance(out.get("env"), dict):
        out["env"] = {k: "<scrubbed>" for k in out["env"].keys()}

    events = out.get("events") or []
    scrubbed_events = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        e = dict(ev)
        if "package_name" in e:
            ecosystem = e.get("ecosystem", "pypi")
            e["package_name"] = anonymize_package(ecosystem, e["package_name"])
        if e.get("service_name"):
            e["service_name"] = anonymize_service(e["service_name"])
        if e.get("pod_name"):
            e["pod_name"] = anonymize_pod(e["pod_name"])
        if e.get("dst_ip"):
            e["dst_ip"] = anonymize_ip(e["dst_ip"])
        if "env" in e and isinstance(e["env"], dict):
            e["env"] = {k: "<scrubbed>" for k in e["env"].keys()}
        scrubbed_events.append(e)
    if events:
        out["events"] = scrubbed_events

    # Tenant id is preserved (we *need* it to scope cost + audit logs)
    # but should never appear in the LLM prompt — the caller is
    # responsible for stripping it before serialising.
    return out
