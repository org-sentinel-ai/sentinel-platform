package crds

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
)

// SentinelPolicy mirrors the existing policies.Policy schema but uses
// Kubernetes-style TypeMeta and ObjectMeta.
type SentinelPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec SentinelPolicySpec `json:"spec,omitempty"`
}

// SentinelPolicySpec is the Kubernetes-shaped spec for SentinelPolicy.
type SentinelPolicySpec struct {
	Match     policies.Match `json:"match"`
	Action    string         `json:"action"`
	Reason    string         `json:"reason,omitempty"`
	ExpiresAt *metav1.Time   `json:"expiresAt,omitempty"`
}

// BlastRadiusBudget limits the scope of blast-radius graph queries.
type BlastRadiusBudget struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec BlastRadiusBudgetSpec `json:"spec,omitempty"`
}

// BlastRadiusBudgetSpec defines the parameters of a blast-radius budget.
type BlastRadiusBudgetSpec struct {
	MaxDepth            int32 `json:"maxDepth"`
	TimeoutSeconds      int32 `json:"timeoutSeconds"`
	MaxAffectedServices int32 `json:"maxAffectedServices"`
}

// SafePinPolicy configures the safe-pin bot auto-PR behaviour.
type SafePinPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec SafePinPolicySpec `json:"spec,omitempty"`
}

// SafePinPolicySpec defines which severities and ecosystems trigger Safe-Pin PRs.
type SafePinPolicySpec struct {
	SeverityThreshold string   `json:"severityThreshold"`
	Ecosystems        []string `json:"ecosystems,omitempty"`
}
