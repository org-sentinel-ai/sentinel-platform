package policies

import (
	"strings"
	"testing"
	"time"
)

func TestParseAndValidate(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr string // substring; "" means accept
	}{
		{
			name: "valid shadow",
			input: `
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata:
  name: deny-imds
  namespace: prod
  createdBy: founder
spec:
  match:
    service: payments
    package: requests
    dstCidr: 169.254.169.254/32
  action: shadow
  reason: IMDS hardening
`,
		},
		{
			name: "valid block with expiry",
			input: `
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata:
  name: block-egress
spec:
  match:
    dstPort: 22
  action: block
  expiresAt: 2030-01-01T00:00:00Z
`,
		},
		{
			name:    "wrong apiVersion",
			wantErr: "apiVersion",
			input: `
apiVersion: sentinel.ai/v2
kind: SentinelPolicy
metadata: { name: x }
spec: { action: shadow, match: {} }
`,
		},
		{
			name:    "wrong kind",
			wantErr: "kind",
			input: `
apiVersion: sentinel.ai/v1
kind: Wrong
metadata: { name: x }
spec: { action: shadow, match: {} }
`,
		},
		{
			name:    "missing name",
			wantErr: "metadata.name",
			input: `
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata: {}
spec: { action: shadow, match: {} }
`,
		},
		{
			name:    "invalid action",
			wantErr: "spec.action",
			input: `
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata: { name: x }
spec: { action: kill, match: {} }
`,
		},
		{
			name:    "bad CIDR",
			wantErr: "dstCidr",
			input: `
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata: { name: x }
spec:
  match: { dstCidr: not-a-cidr }
  action: shadow
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.input))
			if err != nil {
				if tc.wantErr == "" {
					t.Fatalf("unexpected parse error: %v", err)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parse error %q does not contain %q", err.Error(), tc.wantErr)
				}
				return
			}
			err = p.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected validate error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected validate error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestExpired(t *testing.T) {
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	p := &Policy{Spec: Spec{ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}}
	if !p.Expired(now) {
		t.Fatal("policy should be expired")
	}
	p2 := &Policy{} // no expiry
	if p2.Expired(now) {
		t.Fatal("policy without expiry should not expire")
	}
}
