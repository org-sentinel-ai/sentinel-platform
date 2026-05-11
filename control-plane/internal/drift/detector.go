package drift

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// SeverityLevels ordered low → high. Used for bumping on drift.
var severityOrder = []string{"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

// BumpSeverity returns the next-higher severity (or the same value if already
// CRITICAL or if the input is unknown).
func BumpSeverity(s string) string {
	up := strings.ToUpper(s)
	for i, lvl := range severityOrder {
		if lvl == up {
			if i+1 < len(severityOrder) {
				return severityOrder[i+1]
			}
			return up
		}
	}
	// Unknown — return the original string verbatim.
	return s
}

// EventFacts is the slice of the runtime event the detector needs. We accept
// a struct rather than the larger Event proto so the package can be unit
// tested without importing the proto generated code.
type EventFacts struct {
	Ecosystem      string // "python", "node", ...
	Package        string
	Version        string
	SyscallName    string // e.g. "tcp_connect", "execve"
	FileOperation  string // "open", "read", "write"
	HasNetworkDst  bool   // dst_ip/dst_port populated
}

// Result is what the detector returns to the alert-emit code path.
type Result struct {
	Drift             bool
	RuntimeCapability string
	DeclaredSet       []string
}

// Detector talks to the AST engine and caches its responses for 24h.
type Detector struct {
	astBaseURL string
	client     *http.Client
	log        *logrus.Entry

	mu    sync.RWMutex
	cache map[string]cacheEntry
	now   func() time.Time // injectable for tests
}

type cacheEntry struct {
	expiresAt time.Time
	caps      []string
	missing   bool // true means the AST engine returned 404 — cache the negative
}

// NewDetector constructs a Detector. baseURL is the AST engine root (without
// trailing slash). client may be nil — a 5s-timeout default is used.
func NewDetector(baseURL string, client *http.Client) *Detector {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Detector{
		astBaseURL: strings.TrimRight(baseURL, "/"),
		client:     client,
		log:        logrus.WithField("component", "drift"),
		cache:      make(map[string]cacheEntry),
		now:        time.Now,
	}
}

// DeriveRuntimeCapability maps a runtime event onto the Capability enum from
// proto/sentinel/v1/event.proto. Returns "" when the event does not imply a
// capability we know how to check.
func DeriveRuntimeCapability(f EventFacts) string {
	switch {
	case f.HasNetworkDst, strings.EqualFold(f.SyscallName, "tcp_connect"),
		strings.EqualFold(f.SyscallName, "connect"),
		strings.EqualFold(f.SyscallName, "sendto"):
		return "NETWORK_EGRESS"
	case strings.EqualFold(f.SyscallName, "execve"),
		strings.EqualFold(f.SyscallName, "execveat"),
		strings.EqualFold(f.SyscallName, "fork"):
		return "PROCESS_SPAWN"
	case strings.EqualFold(f.FileOperation, "write"),
		strings.EqualFold(f.FileOperation, "unlink"):
		return "FILE_WRITE"
	case strings.EqualFold(f.FileOperation, "read"),
		strings.EqualFold(f.FileOperation, "open"):
		return "FILE_READ"
	}
	return ""
}

// Evaluate looks up the package's declared capabilities and compares them to
// the runtime-observed capability. A nil error with Drift=false means either
// (a) the runtime capability is in the declared set, or (b) we have no signal
// to compare against — both are safe.
func (d *Detector) Evaluate(ctx context.Context, f EventFacts) (*Result, error) {
	runtime := DeriveRuntimeCapability(f)
	if runtime == "" || f.Package == "" {
		return &Result{Drift: false, RuntimeCapability: runtime}, nil
	}

	declared, err := d.lookup(ctx, f.Ecosystem, f.Package, f.Version)
	if err != nil {
		// Soft failure — don't block the alert pipeline.
		d.log.WithError(err).Warn("ast engine lookup failed; proceeding without drift")
		return &Result{Drift: false, RuntimeCapability: runtime}, nil
	}

	// AST engine has no opinion about this package (404 or empty array). We
	// cannot make a drift claim without a declared set — return no drift.
	if len(declared) == 0 {
		return &Result{Drift: false, RuntimeCapability: runtime}, nil
	}

	for _, c := range declared {
		if strings.EqualFold(c, runtime) {
			return &Result{Drift: false, RuntimeCapability: runtime, DeclaredSet: declared}, nil
		}
	}
	return &Result{Drift: true, RuntimeCapability: runtime, DeclaredSet: declared}, nil
}

// lookup is the cached AST-engine call.
func (d *Detector) lookup(ctx context.Context, ecosystem, pkg, version string) ([]string, error) {
	key := cacheKey(ecosystem, pkg, version)
	now := d.now()

	d.mu.RLock()
	entry, ok := d.cache[key]
	d.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		if entry.missing {
			return nil, nil
		}
		return entry.caps, nil
	}

	caps, missing, err := d.fetch(ctx, ecosystem, pkg, version)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	d.cache[key] = cacheEntry{
		expiresAt: now.Add(24 * time.Hour),
		caps:      caps,
		missing:   missing,
	}
	d.mu.Unlock()
	return caps, nil
}

func (d *Detector) fetch(ctx context.Context, ecosystem, pkg, version string) ([]string, bool, error) {
	if d.astBaseURL == "" {
		return nil, false, fmt.Errorf("ast engine URL not configured")
	}
	q := url.Values{}
	q.Set("ecosystem", ecosystem)
	q.Set("package", pkg)
	q.Set("version", version)
	u := d.astBaseURL + "/v1/capabilities?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, true, nil
	}
	if resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("ast engine returned %s", resp.Status)
	}
	var body struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, false, fmt.Errorf("decode ast response: %w", err)
	}
	return body.Capabilities, false, nil
}

func cacheKey(ecosystem, pkg, version string) string {
	return strings.ToLower(ecosystem) + "::" + pkg + "::" + version
}
