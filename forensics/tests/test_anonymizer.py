import json
import os
os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

from app.anonymizer import (
    anonymize_envelope,
    anonymize_ip,
    anonymize_namespace,
    anonymize_package,
    anonymize_pod,
    anonymize_service,
)


def test_anonymize_ip_private_cidrs():
    assert anonymize_ip("10.0.1.42") == "10.0.0.0/8"
    assert anonymize_ip("172.16.5.5") == "172.16.0.0/12"
    assert anonymize_ip("192.168.0.1") == "192.168.0.0/16"


def test_anonymize_ip_imds_special_token():
    assert anonymize_ip("169.254.169.254") == "IMDS"


def test_anonymize_ip_public_is_hashed_consistently():
    a = anonymize_ip("8.8.8.8")
    b = anonymize_ip("8.8.8.9")  # same /24
    assert a == b
    assert a.startswith("PUBLIC_")
    assert anonymize_ip("1.1.1.1") != a


def test_anonymize_ip_invalid_inputs():
    assert anonymize_ip(None) is None
    assert anonymize_ip("not-an-ip") == "INVALID"


def test_anonymize_package_is_deterministic_and_prefixed():
    a = anonymize_package("pypi", "requests")
    b = anonymize_package("pypi", "requests")
    assert a == b
    assert a.startswith("pypi:pkg_")
    assert anonymize_package("npm", "requests") != a  # ecosystem boundary


def test_anonymize_pod_uses_uuidv5():
    a = anonymize_pod("api-server-abc")
    b = anonymize_pod("api-server-abc")
    assert a == b
    assert a.startswith("pod-")
    assert anonymize_pod("other") != a


def test_anonymize_service_is_stable():
    a = anonymize_service("payments")
    b = anonymize_service("payments")
    assert a == b
    assert a.startswith("svc-")


def test_anonymize_envelope_full_walk():
    env = {
        "alert_id": "demo",
        "tenant_id": "t1",
        "events": [
            {
                "ecosystem": "pypi",
                "package_name": "evil",
                "package_version": "1.0",
                "service_name": "billing",
                "pod_name": "billing-7d6",
                "dst_ip": "8.8.8.8",
                "env": {"AWS_SECRET_ACCESS_KEY": "leak", "BORING": "ok"},
            }
        ],
        "env": {"NODE_ENV": "production"},
    }
    out = anonymize_envelope(env)
    ev = out["events"][0]
    assert ev["package_name"].startswith("pypi:pkg_")
    assert ev["service_name"].startswith("svc-")
    assert ev["pod_name"].startswith("pod-")
    assert ev["dst_ip"].startswith("PUBLIC_")
    assert ev["env"] == {"AWS_SECRET_ACCESS_KEY": "<scrubbed>", "BORING": "<scrubbed>"}
    assert out["env"] == {"NODE_ENV": "<scrubbed>"}
    # original envelope untouched
    assert env["events"][0]["package_name"] == "evil"


def test_anonymize_namespace_uses_uuidv5():
    a = anonymize_namespace("prod-pii")
    assert a == anonymize_namespace("prod-pii")
    assert a.startswith("ns-")
    assert anonymize_namespace("default") != a
    assert anonymize_namespace(None) is None


def test_anonymize_envelope_no_raw_entity_survives_anywhere():
    """Fail-closed guarantee: no raw service / pod / package / namespace /
    event-id string may appear anywhere in the scrubbed output, including
    the free-text ``summary`` / ``blast_radius`` fields and the top-level
    (flat control-plane) shape."""
    env = {
        "alert_id": "a1",
        "tenant_id": "t1",
        "severity": "CRITICAL",
        # free-text fields the LLM reads — every referenced entity also
        # appears as a structured field below, so the submap can scrub it.
        "summary": "Outbound connect from payment-processing using evil-pkg in namespace prod-pii",
        "blast_radius": "pod billing-7d6 in payment-processing reached an external host",
        "events": [
            {
                "event_id": "evt-12345",
                "timestamp": "2026-06-10T08:00:00Z",
                "ecosystem": "pypi",
                "package_name": "evil-pkg",
                "package_version": "1.0",
                "service_name": "payment-processing",
                "namespace": "prod-pii",
                "pod_name": "billing-7d6",
                "dst_ip": "8.8.8.8",
                "syscall_name": "connect",
            }
        ],
    }
    out = anonymize_envelope(env)
    blob = json.dumps(out)
    for raw in ("evil-pkg", "payment-processing", "prod-pii", "billing-7d6", "evt-12345"):
        assert raw not in blob, f"raw entity leaked into scrubbed envelope: {raw}"

    ev = out["events"][0]
    assert ev["namespace"].startswith("ns-")
    assert ev["event_id"].startswith("evt_")
    # non-identifying fields preserved for the LLM's reasoning
    assert ev["syscall_name"] == "connect"
    assert ev["package_version"] == "1.0"
    # free text scrubbed via the substitution map
    assert "prod-pii" not in out["summary"]
    assert "billing-7d6" not in out["blast_radius"]
    # original envelope untouched
    assert env["events"][0]["namespace"] == "prod-pii"
    assert env["summary"].startswith("Outbound connect")


def test_anonymize_envelope_flat_control_plane_shape():
    """The Go control plane posts a FLAT envelope; entities at the root
    must be scrubbed too, not just nested events."""
    env = {
        "alert_id": "a2",
        "severity": "HIGH",
        "service_name": "checkout",
        "namespace": "prod",
        "package_name": "requests",
        "ecosystem": "pypi",
        "dst_ip": "10.0.1.5",
    }
    out = anonymize_envelope(env)
    assert out["service_name"].startswith("svc-")
    assert out["namespace"].startswith("ns-")
    assert out["package_name"].startswith("pypi:pkg_")
    assert out["dst_ip"] == "10.0.0.0/8"
