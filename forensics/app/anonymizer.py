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


def anonymize_namespace(name: str | None) -> str | None:
    """K8s namespaces leak environment classification (``prod-pii``)."""
    if not name:
        return None
    return f"ns-{uuid.uuid5(_SENTINEL_NS, name)}"


# Minimum raw-entity length we substitute into free text. Below this,
# substring replacement risks mangling unrelated words.
_MIN_SUBST_LEN = 3


def _apply_submap(value: str, submap: Dict[str, str]) -> str:
    """Replace every known raw entity in a free-text string with its token.

    Longest raw value first so overlapping names (``api`` vs ``api-server``)
    don't partially replace.
    """
    for raw in sorted(submap, key=len, reverse=True):
        if len(raw) >= _MIN_SUBST_LEN and raw in value:
            value = value.replace(raw, submap[raw])
    return value


def _deep_scrub_strings(obj: Any, submap: Dict[str, str]) -> Any:
    """Recursively sweep every string so no raw entity survives anywhere.

    Tokens are HMAC hex / UUIDs and never contain raw entity substrings,
    so re-applying the map to already-tokenised values is idempotent.
    """
    if isinstance(obj, str):
        return _apply_submap(obj, submap)
    if isinstance(obj, dict):
        return {k: _deep_scrub_strings(v, submap) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_scrub_strings(v, submap) for v in obj]
    return obj


def _scrub_entity_fields(d: Dict[str, Any], submap: Dict[str, str]) -> Dict[str, Any]:
    """Tokenise the tenant-identifying fields of one flat dict.

    Handles both the nested per-event shape and the flat control-plane
    envelope (where ``service_name`` / ``namespace`` / etc. sit at the
    root). Every raw->token mapping is recorded in ``submap`` so the
    free-text sweep can scrub ``summary`` / ``blast_radius`` afterwards.
    """
    out = dict(d)
    if out.get("package_name"):
        raw = str(out["package_name"])
        tok = anonymize_package(out.get("ecosystem", "pypi"), raw)
        out["package_name"] = tok
        submap[raw] = tok
    if out.get("service_name"):
        raw = str(out["service_name"])
        tok = anonymize_service(raw)
        out["service_name"] = tok
        submap[raw] = tok
    if out.get("pod_name"):
        raw = str(out["pod_name"])
        tok = anonymize_pod(raw)
        out["pod_name"] = tok
        submap[raw] = tok
    if out.get("namespace"):
        raw = str(out["namespace"])
        tok = anonymize_namespace(raw)
        out["namespace"] = tok
        submap[raw] = tok
    if out.get("dst_ip"):
        out["dst_ip"] = anonymize_ip(out["dst_ip"])
    if out.get("dst_host"):
        raw = str(out["dst_host"])
        tok = hash_token(raw, "host")
        out["dst_host"] = tok
        submap[raw] = tok
    if out.get("event_id"):
        # Hash so an envelope keeps internal correlation but the raw
        # correlation handle never reaches the LLM.
        out["event_id"] = hash_token(str(out["event_id"]), "evt")
    if isinstance(out.get("env"), dict):
        out["env"] = {k: "<scrubbed>" for k in out["env"].keys()}
    return out


def anonymize_envelope(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Walk an alert envelope and return a deep-scrubbed copy.

    Fail-closed: every tenant-identifying field is tokenised, then the
    whole structure is swept once more so that no raw entity string
    (service / pod / package / namespace / host) survives in any
    free-text field (``summary``, ``blast_radius``) or unknown key. The
    original payload is never mutated.
    """
    submap: Dict[str, str] = {}

    # Top-level structured entities (the flat control-plane shape).
    out = _scrub_entity_fields(envelope, submap)

    # Nested per-event entities.
    events = out.get("events") or []
    scrubbed_events = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        scrubbed_events.append(_scrub_entity_fields(ev, submap))
    if events:
        out["events"] = scrubbed_events

    # Second pass: now that the substitution map is complete, sweep all
    # remaining strings (free text + unknown keys) for residual raw
    # entities. This is what makes the boundary fail closed instead of
    # passing unknown fields through verbatim.
    out = _deep_scrub_strings(out, submap)

    # Tenant id is preserved (we *need* it to scope cost + audit logs)
    # but should never appear in the LLM prompt — the caller is
    # responsible for stripping it before serialising.
    return out
