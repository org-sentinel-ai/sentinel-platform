import os
os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

from app.anonymizer import (
    anonymize_envelope,
    anonymize_ip,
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
