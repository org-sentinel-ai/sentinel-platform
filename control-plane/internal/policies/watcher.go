package policies

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/sirupsen/logrus"
)

// UpdateKind enumerates the types of policy change events the watcher emits.
type UpdateKind int

const (
	UpdateUpsert UpdateKind = iota
	UpdateDelete
)

// Update is broadcast to subscribers (e.g. the gRPC WatchPolicies stream) on
// every applied change.
type Update struct {
	Kind   UpdateKind
	Policy *Policy // nil for delete
	Name   string  // populated for both kinds
}

// Watcher watches a directory for policy YAML files and reconciles changes
// into the Store. Subscribers receive Update events for fan-out to agents.
type Watcher struct {
	dir   string
	store *Store
	log   *logrus.Entry

	mu          sync.Mutex
	subscribers map[chan Update]struct{}
	// pathToName lets us map a Delete-on-disk event back to the policy name.
	pathToName map[string]string
}

func NewWatcher(dir string, store *Store) *Watcher {
	return &Watcher{
		dir:         dir,
		store:       store,
		log:         logrus.WithField("component", "policy-watcher"),
		subscribers: make(map[chan Update]struct{}),
		pathToName:  make(map[string]string),
	}
}

// Subscribe returns a channel that receives Update events. The caller is
// responsible for invoking Unsubscribe when done.
func (w *Watcher) Subscribe() chan Update {
	ch := make(chan Update, 16)
	w.mu.Lock()
	w.subscribers[ch] = struct{}{}
	w.mu.Unlock()
	return ch
}

func (w *Watcher) Unsubscribe(ch chan Update) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.subscribers[ch]; ok {
		delete(w.subscribers, ch)
		close(ch)
	}
}

func (w *Watcher) broadcast(u Update) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ch := range w.subscribers {
		select {
		case ch <- u:
		default:
			// Slow subscriber — drop to avoid stalling the watcher.
		}
	}
}

// Run blocks until ctx is cancelled. It performs an initial reconciliation
// of the directory and then services fsnotify events.
func (w *Watcher) Run(ctx context.Context) error {
	if err := os.MkdirAll(w.dir, 0o755); err != nil {
		return err
	}
	notify, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer notify.Close()
	if err := notify.Add(w.dir); err != nil {
		return err
	}
	w.reconcileAll(ctx)

	// Periodic sweep for ExpiresAt-driven purges.
	expiryTicker := time.NewTicker(time.Minute)
	defer expiryTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-notify.Events:
			if !ok {
				return errors.New("fsnotify channel closed")
			}
			w.handleEvent(ctx, ev)
		case err, ok := <-notify.Errors:
			if !ok {
				return errors.New("fsnotify error channel closed")
			}
			w.log.WithError(err).Warn("fsnotify error")
		case <-expiryTicker.C:
			if n, err := w.store.PurgeExpired(ctx, time.Now()); err == nil && n > 0 {
				w.log.WithField("count", n).Info("purged expired policies")
			}
		}
	}
}

func (w *Watcher) handleEvent(ctx context.Context, ev fsnotify.Event) {
	if !isPolicyFile(ev.Name) {
		return
	}
	switch {
	case ev.Op&(fsnotify.Create|fsnotify.Write) != 0:
		w.applyFile(ctx, ev.Name)
	case ev.Op&(fsnotify.Remove|fsnotify.Rename) != 0:
		w.mu.Lock()
		name := w.pathToName[ev.Name]
		delete(w.pathToName, ev.Name)
		w.mu.Unlock()
		if name == "" {
			return
		}
		if err := w.store.Delete(ctx, name, "system:fs-watch"); err != nil {
			w.log.WithError(err).WithField("name", name).Warn("delete failed")
			return
		}
		w.broadcast(Update{Kind: UpdateDelete, Name: name})
	}
}

func (w *Watcher) reconcileAll(ctx context.Context) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		w.log.WithError(err).Warn("reconcile: read dir failed")
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(w.dir, e.Name())
		if isPolicyFile(full) {
			w.applyFile(ctx, full)
		}
	}
}

func (w *Watcher) applyFile(ctx context.Context, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		w.log.WithError(err).WithField("path", path).Warn("read failed")
		return
	}
	p, err := Parse(data)
	if err != nil {
		w.log.WithError(err).WithField("path", path).Error("policy parse failed")
		return
	}
	if err := p.Validate(); err != nil {
		w.log.WithError(err).WithField("path", path).Error("policy validation failed")
		return
	}
	// CRD precedence: if a CRD controller owns this name, skip.
	if source, err := w.store.GetSource(ctx, p.Metadata.Name); err == nil && source == "system:crd-controller" {
		w.log.WithField("name", p.Metadata.Name).Info("skipping fs policy, CRD takes precedence")
		return
	}
	if err := w.store.Upsert(ctx, p, "system:fs-watch"); err != nil {
		w.log.WithError(err).WithField("path", path).Error("policy upsert failed")
		return
	}
	w.mu.Lock()
	w.pathToName[path] = p.Metadata.Name
	w.mu.Unlock()
	w.log.WithFields(logrus.Fields{"path": path, "name": p.Metadata.Name}).Info("policy applied")
	w.broadcast(Update{Kind: UpdateUpsert, Policy: p, Name: p.Metadata.Name})
}

// BroadcastUpsert is exposed so that REST handlers can publish changes through
// the same fan-out fabric (without writing a file). Callers must have already
// persisted the policy.
func (w *Watcher) BroadcastUpsert(p *Policy) {
	w.broadcast(Update{Kind: UpdateUpsert, Policy: p, Name: p.Metadata.Name})
}

// BroadcastDelete fans out a delete signal from the REST layer.
func (w *Watcher) BroadcastDelete(name string) {
	w.broadcast(Update{Kind: UpdateDelete, Name: name})
}

func isPolicyFile(p string) bool {
	low := strings.ToLower(p)
	return strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml")
}
