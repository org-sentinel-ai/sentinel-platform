package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

var saasHTTPClient = &http.Client{Timeout: 10 * time.Second}

// saasEvent is the anonymised shape forwarded to the SaaS control plane.
type saasEvent struct {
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
}

func forwardToSaaS(saasURL string, raw struct {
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
}) error {
	ev := saasEvent{
		EventID:        raw.EventID,
		ServiceName:    anonymizeService(raw.ServiceName),
		Namespace:      raw.Namespace,
		PackageName:    anonymizePackage(raw.Language, raw.PackageName),
		PackageVersion: raw.PackageVersion,
		DstIP:          anonymizeIP(raw.DstIP),
		DstPort:        raw.DstPort,
		SyscallName:    raw.SyscallName,
		Language:       raw.Language,
		FunctionName:   raw.FunctionName,
		FileName:       raw.FileName,
	}
	batch := map[string]interface{}{
		"tenant_id": "default", // TODO: multi-tenant mapping from cluster registration
		"events":    []saasEvent{ev},
		"ts":        time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, saasURL+"/api/v1/telemetry", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sentinel-Tenant-ID", "default")
	resp, err := saasHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("saas returned %s", resp.Status)
	}
	return nil
}

func hashSaaS(value string, prefix string) string {
	mac := hmac.New(sha256.New, []byte("sentinel-dev-anonymizer"))
	mac.Write([]byte(value))
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(mac.Sum(nil))[:16])
}
