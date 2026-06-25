package policies

import (
	"fmt"
	"net"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Action enumerates the policy actions supported by the SentinelPolicy schema.
const (
	ActionShadow = "shadow"
	ActionBlock  = "block"
)

// Metadata describes the user-visible identity of a policy.
type Metadata struct {
	Name      string    `yaml:"name" json:"name"`
	Namespace string    `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	CreatedBy string    `yaml:"createdBy,omitempty" json:"createdBy,omitempty"`
	CreatedAt time.Time `yaml:"createdAt,omitempty" json:"createdAt,omitempty"`
}

// Match selects which runtime events the policy applies to. All non-empty
// fields are AND-ed together.
type Match struct {
	Service string `yaml:"service,omitempty" json:"service,omitempty"`
	Package string `yaml:"package,omitempty" json:"package,omitempty"`
	DstCIDR string `yaml:"dstCidr,omitempty" json:"dstCidr,omitempty"`
	DstPort int32  `yaml:"dstPort,omitempty" json:"dstPort,omitempty"`
}

// Spec is the body of the policy. ExpiresAt is optional — a zero value means
// the policy never expires.
type Spec struct {
	Match     Match     `yaml:"match" json:"match"`
	Action    string    `yaml:"action" json:"action"`
	Reason    string    `yaml:"reason,omitempty" json:"reason,omitempty"`
	ExpiresAt time.Time `yaml:"expiresAt,omitempty" json:"expiresAt,omitempty"`
}

// Policy is the top-level SentinelPolicy document. It matches the YAML shape
// mirrored by the SentinelPolicy CRD (see internal/crds) and documented in
// docs/policy-reference.md.
type Policy struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata"`
	Spec       Spec     `yaml:"spec" json:"spec"`
}

// Parse decodes a single SentinelPolicy YAML document.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("yaml decode: %w", err)
	}
	return &p, nil
}

// Validate enforces the structural invariants of the SentinelPolicy schema.
// The error returned is suitable for surfacing in a structured log.
func (p *Policy) Validate() error {
	if p.APIVersion != "sentinel.ai/v1" {
		return fmt.Errorf("unsupported apiVersion %q (expected sentinel.ai/v1)", p.APIVersion)
	}
	if p.Kind != "SentinelPolicy" {
		return fmt.Errorf("unsupported kind %q (expected SentinelPolicy)", p.Kind)
	}
	if strings.TrimSpace(p.Metadata.Name) == "" {
		return fmt.Errorf("metadata.name is required")
	}
	switch p.Spec.Action {
	case ActionShadow, ActionBlock:
	default:
		return fmt.Errorf("spec.action must be 'shadow' or 'block', got %q", p.Spec.Action)
	}
	if p.Spec.Match.DstCIDR != "" {
		if _, _, err := net.ParseCIDR(p.Spec.Match.DstCIDR); err != nil {
			return fmt.Errorf("spec.match.dstCidr: %w", err)
		}
	}
	if p.Spec.Match.DstPort < 0 || p.Spec.Match.DstPort > 65535 {
		return fmt.Errorf("spec.match.dstPort %d out of range", p.Spec.Match.DstPort)
	}
	return nil
}

// Expired reports whether the policy has passed its expiresAt.
func (p *Policy) Expired(now time.Time) bool {
	if p.Spec.ExpiresAt.IsZero() {
		return false
	}
	return now.After(p.Spec.ExpiresAt)
}
