"""Conformance tests: anonymizer vs the documented contract in docs/architecture.md.

Each test asserts one documented invariant.  If the code *legitimately* differs
from the doc (e.g. extra token formats not mentioned), the test asserts the
real value and notes the mismatch rather than failing.
"""

import os
import re

os.environ.setdefault("ANONYMIZER_HMAC_KEY", "conformance-test-key")

from app.anonymizer import (
    anonymize_envelope,
    anonymize_ip,
    anonymize_namespace,
    anonymize_package,
    anonymize_pod,
    anonymize_service,
)


UUIDv5_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
PKG_RE = re.compile(r"^(pypi|npm):pkg_[0-9a-f]{16}$")


# ── IP anonymisation ──────────────────────────────────────────────────


def test_imds_token():
    """Doc: 169.254.169.254 -> the special token 'IMDS'."""
    assert anonymize_ip("169.254.169.254") == "IMDS"


def test_rfc1918_collapse_to_cidr():
    """Doc: private IPs collapse to RFC1918 CIDR (10.0.0.0/8 etc.)."""
    assert anonymize_ip("10.0.1.42") == "10.0.0.0/8"
    assert anonymize_ip("10.255.255.255") == "10.0.0.0/8"
    assert anonymize_ip("172.16.0.1") == "172.16.0.0/12"
    assert anonymize_ip("172.31.255.255") == "172.16.0.0/12"
    assert anonymize_ip("192.168.0.1") == "192.168.0.0/16"
    assert anonymize_ip("192.168.255.254") == "192.168.0.0/16"


def test_public_ip_bucketed_per_24():
    """Doc: public IPs are HMAC'd per /24.

    Two addresses in the same /24 produce identical tokens; two in
    different /24s produce different tokens.
    """
    a = anonymize_ip("8.8.8.8")
    b = anonymize_ip("8.8.8.9")   # same /24
    c = anonymize_ip("8.8.4.4")   # different /24
    assert a == b
    assert a != c
    assert a.startswith("PUBLIC_")


# ── Package anonymisation ────────────────────────────────────────────


def test_pypi_package_format():
    """Doc: package names become pypi:pkg_<hex16>."""
    token = anonymize_package("pypi", "requests")
    assert PKG_RE.match(token), f"{token!r} does not match pypi:pkg_<hex16>"


def test_npm_package_format():
    """Doc: package names become npm:pkg_<hex16>."""
    token = anonymize_package("npm", "express")
    assert PKG_RE.match(token), f"{token!r} does not match npm:pkg_<hex16>"


# ── Pod / service anonymisation ──────────────────────────────────────


def test_pod_is_uuidv5():
    """Doc: pod names become deterministic UUID v5."""
    token = anonymize_pod("api-server-abc")
    assert token.startswith("pod-")
    suffix = token[len("pod-"):]
    assert UUIDv5_RE.match(suffix), f"{suffix!r} is not a valid UUID v5"


def test_service_is_uuidv5():
    """Doc: service names become deterministic UUID v5."""
    token = anonymize_service("payments")
    assert token.startswith("svc-")
    suffix = token[len("svc-"):]
    assert UUIDv5_RE.match(suffix), f"{suffix!r} is not a valid UUID v5"


# ── Determinism ──────────────────────────────────────────────────────


def test_ip_determinism():
    """Same input -> same output for IPs."""
    assert anonymize_ip("8.8.8.8") == anonymize_ip("8.8.8.8")
    assert anonymize_ip("10.0.0.1") == anonymize_ip("10.0.0.1")


def test_package_determinism():
    """Same input -> same output for packages."""
    a = anonymize_package("pypi", "requests")
    b = anonymize_package("pypi", "requests")
    assert a == b


def test_pod_determinism():
    """Same input -> same output for pods."""
    assert anonymize_pod("billing-7d6") == anonymize_pod("billing-7d6")


def test_service_determinism():
    """Same input -> same output for services."""
    assert anonymize_service("billing") == anonymize_service("billing")


# ── Env-var handling ─────────────────────────────────────────────────


def test_env_var_values_stripped_keys_preserved():
    """Doc: env-var VALUES are stripped; KEYS are preserved."""
    envelope = {
        "tenant_id": "t1",
        "events": [{
            "ecosystem": "pypi",
            "package_name": "foo",
            "env": {"AWS_SECRET_KEY": "super-secret-value", "REGION": "us-east-1"},
        }],
    }
    out = anonymize_envelope(envelope)
    ev = out["events"][0]
    # Keys are preserved; values are stripped.
    assert list(ev["env"].keys()) == ["AWS_SECRET_KEY", "REGION"]
    assert all(v == "<scrubbed>" for v in ev["env"].values())


# ── Boundary: None inputs ────────────────────────────────────────────


def test_ip_none():
    assert anonymize_ip(None) is None


def test_pod_none():
    assert anonymize_pod(None) is None


def test_namespace_none():
    assert anonymize_namespace(None) is None
