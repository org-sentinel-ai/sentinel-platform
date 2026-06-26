package server

import (
	"fmt"
	"net"

	"github.com/google/uuid"
)

func anonymizeIP(ip string) string {
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "INVALID"
	}
	if parsed.IsLoopback() {
		return "127.0.0.0/8"
	}
	// The cloud-metadata endpoint (169.254.169.254) is the highest-signal IP we
	// can see — it is the target of the IMDS SSRF attack class. It must collapse
	// to the special "IMDS" token (per docs/docs/architecture.md), NOT a generic
	// link-local CIDR, so the signal survives anonymization on the SaaS-forward
	// path. This check must run before the link-local branch below, which would
	// otherwise shadow it. Mirrors forensics/app/anonymizer.py and the
	// saas-control-plane anonymizer.
	if parsed.Equal(net.ParseIP("169.254.169.254")) {
		return "IMDS"
	}
	if parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return "169.254.0.0/16"
	}
	privates := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	for _, cidr := range privates {
		_, netw, _ := net.ParseCIDR(cidr)
		if netw.Contains(parsed) {
			return cidr
		}
	}
	if parsed.IsPrivate() {
		return "PRIVATE"
	}
	ip4 := parsed.To4()
	if ip4 != nil {
		_, netw, _ := net.ParseCIDR(ip4.String() + "/24")
		return "PUBLIC_" + hashSaaS(netw.String(), "net")[len("net_"):]
	}
	_, netw, _ := net.ParseCIDR(parsed.String() + "/48")
	return "PUBLIC_" + hashSaaS(netw.String(), "net")[len("net_"):]
}

func anonymizePackage(ecosystem, name string) string {
	if ecosystem == "" {
		ecosystem = "pypi"
	}
	return fmt.Sprintf("%s:%s", ecosystem, hashSaaS(fmt.Sprintf("%s/%s", ecosystem, name), "pkg"))
}

func anonymizeService(name string) string {
	if name == "" {
		return ""
	}
	return fmt.Sprintf("svc-%s", uuid.NewSHA1(uuid.MustParse("c8c2c2c4-7e15-4a1b-bd23-3aa6a9f5e7c1"), []byte(name)))
}

func strPtr(s string) *string     { return &s }
func floatPtr(f float64) *float64 { return &f }
