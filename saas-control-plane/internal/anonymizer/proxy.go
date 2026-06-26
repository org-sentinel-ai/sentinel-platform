package anonymizer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// Stable v5 namespace for derived identifiers.
var sentinelNS = uuid.MustParse("c8c2c2c4-7e15-4a1b-bd23-3aa6a9f5e7c1")

// Proxy receives telemetry from the in-cluster control plane, anonymises
// sensitive fields, and forwards the scrubbed payload to the Tier-2 LLM.
// For this scaffold the actual LLM call is stubbed — we only log what
// would be sent.
type Proxy struct {
	httpClient *http.Client
	log        *logrus.Entry
	// llmURL is the downstream Tier-2 endpoint. Empty means stub mode.
	llmURL string
	// hmacKey is tenant-scoped in production.
	hmacKey []byte
}

// NewProxy creates a new anonymizer proxy.
func NewProxy(llmURL string, hmacKey []byte) *Proxy {
	if len(hmacKey) == 0 {
		hmacKey = []byte("sentinel-dev-anonymizer")
	}
	return &Proxy{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		log:        logrus.WithField("component", "anonymizer-proxy"),
		llmURL:     llmURL,
		hmacKey:    hmacKey,
	}
}

// TelemetryEvent mirrors the event shape the control-plane sends.
type TelemetryEvent struct {
	EventID        string `json:"event_id"`
	ServiceName    string `json:"service_name"`
	Namespace      string `json:"namespace"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	DstIP          string `json:"dst_ip"`
	DstPort        int32  `json:"dst_port"`
	SyscallName    string `json:"syscall_name"`
	Language       string `json:"language"`
	FunctionName   string `json:"function_name"`
	FileName       string `json:"file_name"`
	PodName        string `json:"pod_name,omitempty"`
}

// AnonymizedEvent is the scrubbed form.
type AnonymizedEvent struct {
	EventID        string `json:"event_id"`
	ServiceName    string `json:"service_name"`
	Namespace      string `json:"namespace"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	DstIP          string `json:"dst_ip"`
	DstPort        int32  `json:"dst_port"`
	SyscallName    string `json:"syscall_name"`
	Language       string `json:"language"`
	FunctionName   string `json:"function_name"`
	FileName       string `json:"file_name"`
	PodName        string `json:"pod_name,omitempty"`
}

// HandleHTTP is the entrypoint for incoming telemetry batches.
func (p *Proxy) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var batch struct {
		TenantID string           `json:"tenant_id"`
		Events   []TelemetryEvent `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		p.log.WithError(err).Warn("decode failed")
		http.Error(w, `{"error":"bad_request"}`, http.StatusBadRequest)
		return
	}

	scrubbed := make([]AnonymizedEvent, 0, len(batch.Events))
	for _, ev := range batch.Events {
		scrubbed = append(scrubbed, p.scrub(ev))
	}

	payload := map[string]interface{}{
		"tenant_id": batch.TenantID,
		"events":    scrubbed,
		"ts":        time.Now().UTC().Format(time.RFC3339),
	}

	// Stub: log what would be sent. In production this POSTs to the LLM.
	p.log.WithFields(logrus.Fields{
		"tenant_id": batch.TenantID,
		"count":     len(scrubbed),
		"llm_url":   p.llmURL,
	}).Info("anonymized telemetry batch")

	if p.llmURL != "" {
		if err := p.forward(r.Context(), payload); err != nil {
			p.log.WithError(err).Warn("llm forward failed")
			http.Error(w, `{"error":"forward_failed"}`, http.StatusBadGateway)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"accepted":  len(scrubbed),
		"forwarded": p.llmURL != "",
	})
}

func (p *Proxy) scrub(ev TelemetryEvent) AnonymizedEvent {
	return AnonymizedEvent{
		EventID:        ev.EventID,
		ServiceName:    anonymizeService(ev.ServiceName),
		Namespace:      ev.Namespace, // namespace patterns are not PII
		PackageName:    anonymizePackage(ev.Language, ev.PackageName, p.hmacKey),
		PackageVersion: ev.PackageVersion, // keep version for drift analysis
		DstIP:          anonymizeIP(ev.DstIP, p.hmacKey),
		DstPort:        ev.DstPort,
		SyscallName:    ev.SyscallName,
		Language:       ev.Language,
		FunctionName:   ev.FunctionName, // keep for capability classification
		FileName:       ev.FileName,
		PodName:        anonymizePod(ev.PodName),
	}
}

func (p *Proxy) forward(ctx context.Context, payload map[string]interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.llmURL+"/v1/analyze", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("llm returned %s", resp.Status)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Anonymisation helpers (deterministic)
// ---------------------------------------------------------------------------

func hashToken(value string, prefix string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(mac.Sum(nil))[:16])
}

func anonymizeIP(ip string, key []byte) string {
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "INVALID"
	}
	if parsed.IsLoopback() {
		return "127.0.0.0/8"
	}
	// AWS IMDS — check before link-local since 169.254.169.254 satisfies both.
	if ip == "169.254.169.254" {
		return "IMDS"
	}
	if parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return "169.254.0.0/16"
	}
	// Check RFC1918 private ranges
	privates := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	for _, cidr := range privates {
		_, netw, _ := net.ParseCIDR(cidr)
		if netw.Contains(parsed) {
			return cidr
		}
	}
	if parsed.IsPrivate() {
		return "PRIVATE"
	}
	// Public: bucket by /24 prefix then HMAC.
	ip4 := parsed.To4()
	if ip4 != nil {
		_, netw, _ := net.ParseCIDR(ip4.String() + "/24")
		return "PUBLIC_" + hashToken(netw.String(), "net", key)[len("net_"):]
	}
	// IPv6
	_, netw, _ := net.ParseCIDR(parsed.String() + "/48")
	return "PUBLIC_" + hashToken(netw.String(), "net", key)[len("net_"):]
}

func anonymizePackage(ecosystem, name string, key []byte) string {
	if ecosystem == "" {
		ecosystem = "pypi"
	}
	return fmt.Sprintf("%s:%s", ecosystem, hashToken(fmt.Sprintf("%s/%s", ecosystem, name), "pkg", key))
}

func anonymizePod(name string) string {
	if name == "" {
		return ""
	}
	return fmt.Sprintf("pod-%s", uuid.NewSHA1(sentinelNS, []byte(name)))
}

func anonymizeService(name string) string {
	if name == "" {
		return ""
	}
	return fmt.Sprintf("svc-%s", uuid.NewSHA1(sentinelNS, []byte(name)))
}
