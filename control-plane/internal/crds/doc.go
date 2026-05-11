// Package crds defines the Kubernetes CRD Go types for SentinelPolicy,
// BlastRadiusBudget, and SafePinPolicy.  These structs use the standard
// k8s.io/apimachinery TypeMeta and ObjectMeta embeddings so they can be
// round-tripped through the dynamic client and unstructured converter.
package crds
