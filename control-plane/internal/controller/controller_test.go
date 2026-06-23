package controller

import (
	"context"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/control-plane/internal/crds"
	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dfake "k8s.io/client-go/dynamic/fake"
)

func TestCRDToPolicy(t *testing.T) {
	sp := &crds.SentinelPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "sentinel.ai/v1",
			Kind:       "SentinelPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "block-egress",
			Namespace: "default",
		},
		Spec: crds.SentinelPolicySpec{
			Match: policies.Match{
				Service: "api",
				DstCIDR: "10.0.0.0/8",
			},
			Action: "block",
			Reason: "test",
		},
	}

	p := crdToPolicy(sp)
	if p.Metadata.Name != "block-egress" {
		t.Fatalf("expected name block-egress, got %s", p.Metadata.Name)
	}
	if p.Spec.Action != "block" {
		t.Fatalf("expected action block, got %s", p.Spec.Action)
	}
	if p.Spec.Match.Service != "api" {
		t.Fatalf("expected service api, got %s", p.Spec.Match.Service)
	}
	if p.APIVersion != "sentinel.ai/v1" {
		t.Fatalf("expected apiVersion sentinel.ai/v1, got %s", p.APIVersion)
	}
	if p.Kind != "SentinelPolicy" {
		t.Fatalf("expected kind SentinelPolicy, got %s", p.Kind)
	}
}

func TestCRDToPolicyWithExpiry(t *testing.T) {
	ts := metav1.Now()
	sp := &crds.SentinelPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "sentinel.ai/v1",
			Kind:       "SentinelPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name: "expiring-policy",
		},
		Spec: crds.SentinelPolicySpec{
			Match: policies.Match{
				Service: "api",
			},
			Action:    "shadow",
			ExpiresAt: &ts,
		},
	}

	p := crdToPolicy(sp)
	if !p.Spec.ExpiresAt.Equal(ts.Time) {
		t.Fatalf("expected expiresAt %v, got %v", ts.Time, p.Spec.ExpiresAt)
	}
}

func TestIsCRDManaged(t *testing.T) {
	c := New(nil, nil, nil)
	c.crdManaged["foo"] = struct{}{}
	if !c.IsCRDManaged("foo") {
		t.Fatal("expected foo to be CRD managed")
	}
	if c.IsCRDManaged("bar") {
		t.Fatal("expected bar to not be CRD managed")
	}
}

func TestControllerRunWithFakeClient(t *testing.T) {
	scheme := runtime.NewScheme()
	// The controller LISTs every CRD it watches (controller.go gvrs). The
	// fake dynamic client panics on a LIST whose list-kind it doesn't know,
	// so register a list-kind for each watched resource.
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "sentinel.ai", Version: "v1", Resource: "sentinelpolicies"}:   "SentinelPolicyList",
		{Group: "sentinel.ai", Version: "v1", Resource: "blastradiusbudgets"}: "BlastRadiusBudgetList",
		{Group: "sentinel.ai", Version: "v1", Resource: "safepinpolicies"}:    "SafePinPolicyList",
	}
	client := dfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)

	c := New(nil, nil, nil)
	c.client = client

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Run(ctx)
	}()

	// Give the informers a moment to start.
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil && err != context.Canceled {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("controller did not stop")
	}
}
