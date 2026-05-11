package suppressions

import (
	"testing"
	"time"
)

func TestMatches(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	rules := []Rule{
		{Scope: ScopeService, Value: "payments"},
		{Scope: ScopePackage, Value: "requests"},
		{Scope: ScopeDstIP, Value: "1.2.3.4"},
		{Scope: ScopeService, Value: "expired", ExpiresAt: &past},
		{Scope: ScopeService, Value: "future-ok", ExpiresAt: &future},
	}
	cases := []struct {
		name              string
		service, pkg, ip  string
		want              bool
	}{
		{"service hit", "payments", "x", "9.9.9.9", true},
		{"package hit", "x", "requests", "9.9.9.9", true},
		{"ip hit", "x", "y", "1.2.3.4", true},
		{"no match", "x", "y", "9.9.9.9", false},
		{"expired ignored", "expired", "y", "9.9.9.9", false},
		{"future not expired", "future-ok", "y", "9.9.9.9", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Matches(rules, c.service, c.pkg, c.ip); got != c.want {
				t.Fatalf("Matches(%q,%q,%q) = %v, want %v", c.service, c.pkg, c.ip, got, c.want)
			}
		})
	}
}
