package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/sentinel-ai/sentinel/control-plane/internal/audit"
	"github.com/sentinel-ai/sentinel/control-plane/internal/crds"
	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
	"github.com/sirupsen/logrus"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

// Controller watches Sentinel CRDs and syncs them into the control-plane
// policy store.  SentinelPolicy objects are converted to the native
// policies.Policy type and broadcast to agents.  BlastRadiusBudget and
// SafePinPolicy are persisted as raw JSON so they can be read by future
// consumers; the REST policy API intentionally skips non-SentinelPolicy
// rows.
type Controller struct {
	store   *policies.Store
	watcher *policies.Watcher
	audit   *audit.Store
	log     *logrus.Entry

	client  dynamic.Interface
	factory dynamicinformer.DynamicSharedInformerFactory

	// crdManaged tracks names that are currently owned by a CRD so the
	// filesystem watcher can defer to CRD precedence.
	crdManaged map[string]struct{}
}

// New creates a Controller.  Nil arguments are acceptable for the
// watcher and audit store (the controller degrades gracefully).
func New(store *policies.Store, watcher *policies.Watcher, auditStore *audit.Store) *Controller {
	return &Controller{
		store:      store,
		watcher:    watcher,
		audit:      auditStore,
		log:        logrus.WithField("component", "crd-controller"),
		crdManaged: make(map[string]struct{}),
	}
}

// IsCRDManaged reports whether the named policy is currently owned by a
// CRD.  The filesystem watcher uses this to skip files when the CRD
// source takes precedence.
func (c *Controller) IsCRDManaged(name string) bool {
	_, ok := c.crdManaged[name]
	return ok
}

// Run blocks until ctx is cancelled.  It builds a Kubernetes dynamic
// client (in-cluster or from KUBECONFIG) and starts informers for the
// three Sentinel CRD types.
func (c *Controller) Run(ctx context.Context) error {
	var client dynamic.Interface
	if c.client != nil {
		client = c.client
	} else {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
			loadingRules.ExplicitPath = os.Getenv("KUBECONFIG")
			cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
				loadingRules,
				&clientcmd.ConfigOverrides{},
			).ClientConfig()
			if err != nil {
				return fmt.Errorf("kubernetes config: %w", err)
			}
		}

		client, err = dynamic.NewForConfig(cfg)
		if err != nil {
			return fmt.Errorf("dynamic client: %w", err)
		}
	}
	c.client = client
	c.factory = dynamicinformer.NewDynamicSharedInformerFactory(client, 30*time.Second)

	gvrs := []schema.GroupVersionResource{
		{Group: "sentinel.ai", Version: "v1", Resource: "sentinelpolicies"},
		{Group: "sentinel.ai", Version: "v1", Resource: "blastradiusbudgets"},
		{Group: "sentinel.ai", Version: "v1", Resource: "safepinpolicies"},
	}

	for _, gvr := range gvrs {
		informer := c.factory.ForResource(gvr).Informer()
		resource := gvr.Resource
		informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(obj interface{}) { c.onAdd(resource, obj) },
			UpdateFunc: func(_, newObj interface{}) { c.onUpdate(resource, newObj) },
			DeleteFunc: func(obj interface{}) { c.onDelete(resource, obj) },
		})
	}

	c.factory.Start(ctx.Done())
	c.factory.WaitForCacheSync(ctx.Done())

	c.log.Info("CRD controller started")
	<-ctx.Done()
	c.log.Info("CRD controller shutting down")
	return ctx.Err()
}

func (c *Controller) onAdd(resource string, obj interface{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	u := obj.(*unstructured.Unstructured)
	name := u.GetName()

	switch resource {
	case "sentinelpolicies":
		c.syncSentinelPolicy(ctx, u, "create")
	case "blastradiusbudgets":
		c.syncBlastRadiusBudget(ctx, u, "create")
	case "safepinpolicies":
		c.syncSafePinPolicy(ctx, u, "create")
	}

	c.crdManaged[name] = struct{}{}
	c.log.WithFields(logrus.Fields{"resource": resource, "name": name}).Info("CRD added")
}

func (c *Controller) onUpdate(resource string, obj interface{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	u := obj.(*unstructured.Unstructured)
	name := u.GetName()

	switch resource {
	case "sentinelpolicies":
		c.syncSentinelPolicy(ctx, u, "update")
	case "blastradiusbudgets":
		c.syncBlastRadiusBudget(ctx, u, "update")
	case "safepinpolicies":
		c.syncSafePinPolicy(ctx, u, "update")
	}

	c.crdManaged[name] = struct{}{}
	c.log.WithFields(logrus.Fields{"resource": resource, "name": name}).Info("CRD updated")
}

func (c *Controller) onDelete(resource string, obj interface{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var name string
	switch t := obj.(type) {
	case *unstructured.Unstructured:
		name = t.GetName()
	case cache.DeletedFinalStateUnknown:
		if u, ok := t.Obj.(*unstructured.Unstructured); ok {
			name = u.GetName()
		} else {
			return
		}
	default:
		return
	}

	if name == "" {
		return
	}

	delete(c.crdManaged, name)

	if c.store == nil {
		return
	}

	if err := c.store.Delete(ctx, name, "system:crd-controller"); err != nil {
		c.log.WithError(err).WithField("name", name).Warn("failed to delete CRD policy from store")
		return
	}

	if resource == "sentinelpolicies" && c.watcher != nil {
		c.watcher.BroadcastDelete(name)
	}

	if resource != "sentinelpolicies" {
		c.writeAudit(ctx, name, "delete", resource, nil, nil)
	}

	c.log.WithFields(logrus.Fields{"resource": resource, "name": name}).Info("CRD deleted")
}

func (c *Controller) syncSentinelPolicy(ctx context.Context, u *unstructured.Unstructured, action string) {
	if c.store == nil {
		return
	}

	var sp crds.SentinelPolicy
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sp); err != nil {
		c.log.WithError(err).WithField("name", u.GetName()).Error("failed to convert SentinelPolicy")
		return
	}

	p := crdToPolicy(&sp)
	if err := p.Validate(); err != nil {
		c.log.WithError(err).WithField("name", p.Metadata.Name).Error("CRD SentinelPolicy validation failed")
		return
	}

	if err := c.store.Upsert(ctx, p, "system:crd-controller"); err != nil {
		c.log.WithError(err).WithField("name", p.Metadata.Name).Error("failed to upsert CRD SentinelPolicy")
		return
	}

	if c.watcher != nil {
		c.watcher.BroadcastUpsert(p)
	}

	// Audit is written inline by policies.Store.Upsert.
	c.log.WithField("name", p.Metadata.Name).Info("CRD SentinelPolicy synced")
}

func (c *Controller) syncBlastRadiusBudget(ctx context.Context, u *unstructured.Unstructured, action string) {
	if c.store == nil {
		return
	}

	var brb crds.BlastRadiusBudget
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &brb); err != nil {
		c.log.WithError(err).WithField("name", u.GetName()).Error("failed to convert BlastRadiusBudget")
		return
	}

	conditions, err := json.Marshal(brb)
	if err != nil {
		c.log.WithError(err).WithField("name", brb.Name).Error("failed to marshal BlastRadiusBudget")
		return
	}

	if err := c.store.Sync(ctx, brb.Name, "BlastRadiusBudget", conditions, "system:crd-controller"); err != nil {
		c.log.WithError(err).WithField("name", brb.Name).Error("failed to sync BlastRadiusBudget")
		return
	}

	c.writeAudit(ctx, brb.Name, action, "blastradiusbudget", nil, conditions)
	c.log.WithField("name", brb.Name).Info("CRD BlastRadiusBudget synced")
}

func (c *Controller) syncSafePinPolicy(ctx context.Context, u *unstructured.Unstructured, action string) {
	if c.store == nil {
		return
	}

	var spp crds.SafePinPolicy
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &spp); err != nil {
		c.log.WithError(err).WithField("name", u.GetName()).Error("failed to convert SafePinPolicy")
		return
	}

	conditions, err := json.Marshal(spp)
	if err != nil {
		c.log.WithError(err).WithField("name", spp.Name).Error("failed to marshal SafePinPolicy")
		return
	}

	if err := c.store.Sync(ctx, spp.Name, "SafePinPolicy", conditions, "system:crd-controller"); err != nil {
		c.log.WithError(err).WithField("name", spp.Name).Error("failed to sync SafePinPolicy")
		return
	}

	c.writeAudit(ctx, spp.Name, action, "safepinpolicy", nil, conditions)
	c.log.WithField("name", spp.Name).Info("CRD SafePinPolicy synced")
}

func crdToPolicy(sp *crds.SentinelPolicy) *policies.Policy {
	p := &policies.Policy{
		APIVersion: "sentinel.ai/v1",
		Kind:       "SentinelPolicy",
		Metadata: policies.Metadata{
			Name:      sp.Name,
			Namespace: sp.Namespace,
		},
		Spec: policies.Spec{
			Match:  sp.Spec.Match,
			Action: sp.Spec.Action,
			Reason: sp.Spec.Reason,
		},
	}
	if sp.Spec.ExpiresAt != nil {
		p.Spec.ExpiresAt = sp.Spec.ExpiresAt.Time
	}
	return p
}

func (c *Controller) writeAudit(ctx context.Context, name, action, resourceType string, before, after []byte) {
	if c.audit == nil {
		return
	}
	entry := audit.Entry{
		Actor:        "system:crd-controller",
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   name,
		Before:       before,
		After:        after,
	}
	if err := c.audit.Write(ctx, entry); err != nil {
		c.log.WithError(err).Warn("failed to write audit entry")
	}
}
