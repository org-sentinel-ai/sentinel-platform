package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/google/uuid"
)

// MockAgent simulates the Sentinel eBPF agent for integration testing.
// It triggers the victim-python SSRF endpoint and then emits the corresponding
// telemetry event to the control plane, reproducing the Week 2 gate scenario.

func main() {
	victimURL := os.Getenv("VICTIM_URL")
	if victimURL == "" {
		victimURL = "http://victim-python:8000"
	}
	cpURL := os.Getenv("CONTROL_PLANE_URL")
	if cpURL == "" {
		cpURL = "http://control-plane:8080"
	}

	fmt.Println("==> Mock Agent: triggering IMDS SSRF on victim-python...")
	resp, err := http.Post(victimURL+"/trigger-ssrf", "application/json", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to trigger SSRF: %v\n", err)
		os.Exit(1)
	}
	resp.Body.Close()
	fmt.Printf("    victim responded with status %d\n", resp.StatusCode)

	// Small delay to simulate BPF -> userspace -> gRPC latency.
	time.Sleep(500 * time.Millisecond)

	fmt.Println("==> Mock Agent: emitting telemetry event to control plane...")
	event := map[string]interface{}{
		"event_id":        uuid.New().String(),
		"service_name":    "victim-python",
		"namespace":       "default",
		"package_name":    "pyymal",
		"package_version": "1.2.3",
		"dst_ip":          "169.254.169.254",
		"dst_port":        int32(80),
		"syscall_name":    "tcp_connect",
		"language":        "python",
		"function_name":   "trigger_ssrf",
		"file_name":       "main.py",
	}

	body, _ := json.Marshal(event)
	resp, err = http.Post(cpURL+"/api/v1/events", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to emit event: %v\n", err)
		os.Exit(1)
	}
	resp.Body.Close()
	fmt.Printf("    control plane responded with status %d\n", resp.StatusCode)

	// Verify alert created.
	fmt.Println("==> Mock Agent: verifying alert was created...")
	for i := 0; i < 10; i++ {
		time.Sleep(500 * time.Millisecond)
		resp, err := http.Get(cpURL + "/api/v1/alerts?service_name=victim-python")
		if err != nil {
			continue
		}
		var result struct {
			Alerts []map[string]interface{} `json:"alerts"`
			Total  int                      `json:"total"`
		}
		json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if result.Total > 0 {
			fmt.Printf("    SUCCESS: alert created (total=%d)\n", result.Total)
			os.Exit(0)
		}
	}

	fmt.Fprintln(os.Stderr, "    FAILURE: alert was not created within 5s")
	os.Exit(1)
}
