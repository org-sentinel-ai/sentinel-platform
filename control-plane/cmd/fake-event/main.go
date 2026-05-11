package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/google/uuid"
)

func main() {
	apiURL := os.Getenv("CONTROL_PLANE_URL")
	if apiURL == "" {
		apiURL = "http://localhost:8080"
	}

	alert := map[string]interface{}{
		"alert_id":    uuid.New().String(),
		"severity":    "HIGH",
		"status":      "OPEN",
		"service_name": "victim-python",
		"namespace":   "default",
		"package_name": "pyymal",
		"package_version": "1.2.3",
		"anomaly_type": "novelty",
		"score":       0.97,
		"blocked":     false,
		"rule_name":   "IMDS-SSRF-Novelty",
	}

	body, _ := json.Marshal(alert)
	resp, err := http.Post(apiURL+"/api/v1/alerts", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to inject fake alert: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	fmt.Printf("injected fake alert -> status %d\n", resp.StatusCode)
}
