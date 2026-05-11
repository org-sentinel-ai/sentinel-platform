// Package controller implements a Kubernetes CRD controller that watches
// SentinelPolicy, BlastRadiusBudget, and SafePinPolicy resources and
// syncs them into the control-plane policy store.  The controller uses
// the dynamic client informer pattern and respects CRD precedence over
// filesystem policies.
package controller
