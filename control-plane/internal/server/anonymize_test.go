package server

import (
	"regexp"
	"testing"
)

func TestAnonymizeIP_IMDS(t *testing.T) {
	// 169.254.169.254 (cloud-metadata endpoint, the IMDS SSRF target) must
	// collapse to the special "IMDS" token per docs/docs/architecture.md, not
	// the generic link-local CIDR. Guards against the link-local branch
	// shadowing it. Must stay consistent with forensics + saas-control-plane.
	if got := anonymizeIP("169.254.169.254"); got != "IMDS" {
		t.Fatalf("anonymizeIP(169.254.169.254) = %q; want IMDS", got)
	}
}

func TestAnonymizeIP_LinkLocalNonIMDS(t *testing.T) {
	// Other link-local addresses still collapse to the generic CIDR — only the
	// metadata IP is special-cased.
	if got := anonymizeIP("169.254.1.1"); got != "169.254.0.0/16" {
		t.Fatalf("anonymizeIP(169.254.1.1) = %q; want 169.254.0.0/16", got)
	}
}

func TestAnonymizeIP_RFC1918(t *testing.T) {
	tests := []struct {
		ip   string
		want string
	}{
		{"10.0.0.1", "10.0.0.0/8"},
		{"10.255.255.255", "10.0.0.0/8"},
		{"192.168.1.1", "192.168.0.0/16"},
		{"192.168.0.0", "192.168.0.0/16"},
		{"172.16.0.1", "172.16.0.0/12"},
		{"172.31.255.255", "172.16.0.0/12"},
	}
	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			got := anonymizeIP(tc.ip)
			if got != tc.want {
				t.Fatalf("anonymizeIP(%q) = %q; want %q", tc.ip, got, tc.want)
			}
		})
	}
}

func TestAnonymizeIP_Deterministic(t *testing.T) {
	a := anonymizeIP("10.0.0.1")
	b := anonymizeIP("10.0.0.1")
	if a != b {
		t.Fatal("anonymizeIP is not deterministic")
	}
}

func TestAnonymizeIP_Empty(t *testing.T) {
	if got := anonymizeIP(""); got != "" {
		t.Fatalf("anonymizeIP('') = %q; want ''", got)
	}
}

func TestAnonymizePackage_PyPI(t *testing.T) {
	got := anonymizePackage("pypi", "requests")
	re := regexp.MustCompile(`^pypi:pkg_[a-f0-9]{16}$`)
	if !re.MatchString(got) {
		t.Fatalf("anonymizePackage('pypi', 'requests') = %q; want pypi:pkg_<hex16>", got)
	}
}

func TestAnonymizePackage_NPM(t *testing.T) {
	got := anonymizePackage("npm", "lodash")
	re := regexp.MustCompile(`^npm:pkg_[a-f0-9]{16}$`)
	if !re.MatchString(got) {
		t.Fatalf("anonymizePackage('npm', 'lodash') = %q; want npm:pkg_<hex16>", got)
	}
}

func TestAnonymizePackage_DefaultEcosystem(t *testing.T) {
	got := anonymizePackage("", "foo")
	re := regexp.MustCompile(`^pypi:pkg_[a-f0-9]{16}$`)
	if !re.MatchString(got) {
		t.Fatalf("anonymizePackage('', 'foo') = %q; want pypi:pkg_<hex16>", got)
	}
}

func TestAnonymizePackage_Deterministic(t *testing.T) {
	a := anonymizePackage("pypi", "requests")
	b := anonymizePackage("pypi", "requests")
	if a != b {
		t.Fatal("anonymizePackage is not deterministic")
	}
}

func TestAnonymizeService_Empty(t *testing.T) {
	if got := anonymizeService(""); got != "" {
		t.Fatalf("anonymizeService('') = %q; want ''", got)
	}
}

func TestAnonymizeService_DeterministicUUIDv5(t *testing.T) {
	a := anonymizeService("my-service")
	b := anonymizeService("my-service")
	if a != b {
		t.Fatal("anonymizeService is not deterministic")
	}
	re := regexp.MustCompile(`^svc-[a-f0-9\-]+$`)
	if !re.MatchString(a) {
		t.Fatalf("anonymizeService('my-service') = %q; want svc-<uuid>", a)
	}
}
