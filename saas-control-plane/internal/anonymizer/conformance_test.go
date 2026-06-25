package anonymizer

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

var (
	uuidv5RE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	pkgRE    = regexp.MustCompile(`^(pypi|npm):pkg_[0-9a-f]{16}$`)
)

// testKey is a stable HMAC key for deterministic assertions.
var testKey = []byte("conformance-test-key")

func TestAnonymizeIP_IMDS(t *testing.T) {
	// Doc: 169.254.169.254 -> the special token "IMDS"
	if got := anonymizeIP("169.254.169.254", testKey); got != "IMDS" {
		t.Errorf("anonymizeIP(169.254.169.254) = %q; want %q", got, "IMDS")
	}
}

func TestAnonymizeIP_RFC1918(t *testing.T) {
	// Doc: private IPs collapse to RFC1918 CIDR
	cases := []struct{ ip, want string }{
		{"10.0.1.42", "10.0.0.0/8"},
		{"10.255.255.255", "10.0.0.0/8"},
		{"172.16.0.1", "172.16.0.0/12"},
		{"172.31.255.255", "172.16.0.0/12"},
		{"192.168.0.1", "192.168.0.0/16"},
		{"192.168.255.254", "192.168.0.0/16"},
	}
	for _, c := range cases {
		if got := anonymizeIP(c.ip, testKey); got != c.want {
			t.Errorf("anonymizeIP(%q) = %q; want %q", c.ip, got, c.want)
		}
	}
}

func TestAnonymizeIP_PublicBucketedPer24(t *testing.T) {
	// Doc: public IPs are HMAC'd per /24
	a := anonymizeIP("8.8.8.8", testKey)
	b := anonymizeIP("8.8.8.9", testKey) // same /24
	c := anonymizeIP("8.8.4.4", testKey) // different /24
	if a != b {
		t.Errorf("8.8.8.8 and 8.8.8.9 (same /24) differ: %q vs %q", a, b)
	}
	if a == c {
		t.Errorf("8.8.8.8 and 8.8.4.4 (different /24) should differ but got %q", a)
	}
	if !strings.HasPrefix(a, "PUBLIC_") {
		t.Errorf("public IP token %q should start with PUBLIC_", a)
	}
}

func TestAnonymizePackage_Format(t *testing.T) {
	// Doc: package names become pypi:pkg_<hex16> or npm:pkg_<hex16>
	for _, ec := range []string{"pypi", "npm"} {
		tok := anonymizePackage(ec, "requests", testKey)
		if !pkgRE.MatchString(tok) {
			t.Errorf("anonymizePackage(%q, requests) = %q; does not match %s", ec, tok, pkgRE)
		}
	}
}

func TestAnonymizePackage_EcosystemDefault(t *testing.T) {
	// When ecosystem is empty, the Go impl defaults to "pypi".
	tok := anonymizePackage("", "foo", testKey)
	if !strings.HasPrefix(tok, "pypi:") {
		t.Errorf("empty ecosystem should default to pypi, got %q", tok)
	}
}

func TestAnonymizePod_IsUUIDv5(t *testing.T) {
	// Doc: pod names become deterministic UUID v5
	tok := anonymizePod("api-server-abc")
	if !strings.HasPrefix(tok, "pod-") {
		t.Errorf("pod token %q should start with pod-", tok)
	}
	suffix := tok[len("pod-"):]
	if !uuidv5RE.MatchString(suffix) {
		t.Errorf("pod suffix %q is not a valid UUID v5", suffix)
	}
}

func TestAnonymizeService_IsUUIDv5(t *testing.T) {
	// Doc: service names become deterministic UUID v5
	tok := anonymizeService("payments")
	if !strings.HasPrefix(tok, "svc-") {
		t.Errorf("service token %q should start with svc-", tok)
	}
	suffix := tok[len("svc-"):]
	if !uuidv5RE.MatchString(suffix) {
		t.Errorf("service suffix %q is not a valid UUID v5", suffix)
	}
}

func TestDeterminism(t *testing.T) {
	// Same input twice -> same output for every anonymizer function.
	{
		a := anonymizeIP("8.8.8.8", testKey)
		b := anonymizeIP("8.8.8.8", testKey)
		if a != b {
			t.Errorf("IP determinism failed: %q vs %q", a, b)
		}
	}
	{
		a := anonymizePackage("pypi", "requests", testKey)
		b := anonymizePackage("pypi", "requests", testKey)
		if a != b {
			t.Errorf("package determinism failed: %q vs %q", a, b)
		}
	}
	{
		a := anonymizePod("billing-7d6")
		b := anonymizePod("billing-7d6")
		if a != b {
			t.Errorf("pod determinism failed: %q vs %q", a, b)
		}
	}
	{
		a := anonymizeService("billing")
		b := anonymizeService("billing")
		if a != b {
			t.Errorf("service determinism failed: %q vs %q", a, b)
		}
	}
}

func TestEmptyInputs(t *testing.T) {
	if got := anonymizeIP("", testKey); got != "" {
		t.Errorf("empty IP should return empty, got %q", got)
	}
	if got := anonymizePod(""); got != "" {
		t.Errorf("empty pod should return empty, got %q", got)
	}
	if got := anonymizeService(""); got != "" {
		t.Errorf("empty service should return empty, got %q", got)
	}
}

func TestEnvVarStrippingNotImplemented(t *testing.T) {
	// NOTE(doc-deviation): The documented contract requires env-var VALUES to
	// be stripped while KEYS are preserved.  The Go proxy's TelemetryEvent
	// struct does not carry an env field, and the scrub path has no env-var
	// handling.  This test exists to document the gap rather than silently
	// ignoring it.
	t.Log("env-var stripping is NOT implemented in the Go anonymizer proxy")
	t.Log("TelemetryEvent has no 'env' field; scrub() does not strip env values")
	t.Log("The Python forensics implemention covers this requirement.")
}

func TestAnonymizeGO_ProxyKeyConsistency(t *testing.T) {
	// Verify that anonymizeIP uses the provided key — if it used a hardcoded
	// key instead, different keys would produce different IP tokens.
	keyA := []byte("key-a")
	keyB := []byte("key-b")
	ipa := anonymizeIP("1.2.3.4", keyA)
	ipb := anonymizeIP("1.2.3.4", keyB)
	if ipa == ipb {
		t.Error("different HMAC keys should produce different public IP tokens")
	}
	// But with the same key they must match.
	ipc := anonymizeIP("1.2.3.4", keyA)
	if ipa != ipc {
		t.Error("same HMAC key should produce the same public IP token")
	}
}

// Ensure the test construct compiles and is referenced.
var _ = fmt.Sprintf("conformance: key=%q", testKey)
