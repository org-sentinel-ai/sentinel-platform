// Package attestation provides a minimal Sigstore Rekor client for
// verifying that a package artifact has been attested and that the
// signer identity matches expectations.
package attestation

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Finding is a single attestation verification hit.
type Finding struct {
	Artifact string `json:"artifact"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Details  string `json:"details,omitempty"`
}

// Client wraps the Rekor REST API.
type Client struct {
	Base   string // e.g. https://rekor.sigstore.dev
	HTTP   *http.Client
}

// New creates a Client with the default configuration.
func New() *Client {
	return &Client{
		Base: "https://rekor.sigstore.dev",
		HTTP: &http.Client{Timeout: 10 * time.Second},
	}
}

// Check verifies the attestation status of an artifact.
//   - artifactHash: SHA256 of the artifact (hex, with or without sha256: prefix)
//   - expectedSigner: if non-empty, the expected signer email/URI
//   - previousEntryID: if non-empty, the UUID of a previously-known Rekor entry
func (c *Client) Check(artifactHash, expectedSigner, previousEntryID string) ([]Finding, error) {
	base := c.Base
	if base == "" {
		base = "https://rekor.sigstore.dev"
	}

	hash := stripPrefix(artifactHash)
	url := fmt.Sprintf("%s/api/v1/log/entries?hash=sha256:%s", base, hash)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// 404 or empty response means never-attested → no finding.
	if resp.StatusCode == http.StatusNotFound {
		if previousEntryID != "" {
			return []Finding{{
				Artifact: artifactHash,
				Rule:     "missing-attestation",
				Severity: "MEDIUM",
				Details:  "previously-attested entry no longer found",
			}}, nil
		}
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rekor api %s: status %s", url, resp.Status)
	}

	var entries map[string]rekorEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}

	// If no entries and previous was provided → previously-attested now missing.
	if len(entries) == 0 {
		if previousEntryID != "" {
			return []Finding{{
				Artifact: artifactHash,
				Rule:     "missing-attestation",
				Severity: "MEDIUM",
				Details:  "previously-attested entry no longer found",
			}}, nil
		}
		return nil, nil
	}

	var findings []Finding
	for uuid, entry := range entries {
		// If previous entry was provided, verify it's still present.
		if previousEntryID != "" && uuid != previousEntryID {
			findings = append(findings, Finding{
				Artifact: artifactHash,
				Rule:     "missing-attestation",
				Severity: "MEDIUM",
				Details:  "previously-attested entry no longer found",
			})
		}

		// Signer mismatch check.
		if expectedSigner != "" {
			signer := extractSigner(entry)
			if signer != "" && signer != expectedSigner {
				findings = append(findings, Finding{
					Artifact: artifactHash,
					Rule:     "signer-mismatch",
					Severity: "HIGH",
					Details:  fmt.Sprintf("expected signer %q, got %q", expectedSigner, signer),
				})
			}
		}
	}

	return findings, nil
}

func stripPrefix(h string) string {
	if len(h) > 7 && h[:7] == "sha256:" {
		return h[7:]
	}
	return h
}

func extractSigner(e rekorEntry) string {
	// Best-effort extraction from the simplified Rekor entry shape.
	for _, sig := range e.Verification.Signatures {
		if sig.Subject != "" {
			return sig.Subject
		}
		if sig.Issuer != "" {
			return sig.Issuer
		}
	}
	return ""
}

type rekorEntry struct {
	Verification struct {
		Signatures []struct {
			Subject string `json:"subject,omitempty"`
			Issuer  string `json:"issuer,omitempty"`
		} `json:"signatures,omitempty"`
	} `json:"verification,omitempty"`
}
