package slack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/sirupsen/logrus"
)

// Notifier sends Slack alert cards using the Block Kit payload prepared
// by the forensics service (and persisted by the control-plane as
// JSONB in the alerts row).  If no rich card is available we fall back
// to the historical one-line text — this lets the system degrade
// gracefully when forensics is down.
type Notifier struct {
	webhookURL string
	client     *http.Client
	log        *logrus.Entry
}

func NewNotifier(webhookURL string) *Notifier {
	return &Notifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: 10 * time.Second},
		log:        logrus.WithField("component", "slack"),
	}
}

// AlertPayload is the data needed to render a Slack message.  SlackCard
// is the rich Block Kit payload (populated from the forensics flow).
// When nil/empty we fall back to the one-line template.
type AlertPayload struct {
	AlertID        string
	Severity       string
	ServiceName    string
	Namespace      string
	PackageName    string
	PackageVersion string
	DstIP          string
	DstPort        int32
	Blocked        bool
	Score          float64

	// SlackCard is the JSONB blob populated by the forensics service.
	// Shape:
	//   {"text": "...", "severity": "...", "blocks": [Block Kit blocks]}
	// When nil or unparseable we fall back to the one-line summary.
	SlackCard []byte
}

// slackBlock is a permissive struct matching Slack Block Kit's wire
// shape.  We forward whatever the forensics service produced.
type slackBlock = map[string]any

type slackCard struct {
	Text     string       `json:"text"`
	Severity string       `json:"severity,omitempty"`
	Blocks   []slackBlock `json:"blocks,omitempty"`
}

// SendAlert posts an alert card to the configured Slack webhook.
//
// Resolution order:
//   1. If SlackCard is non-empty and parses to a slackCard with blocks,
//      send the Block Kit payload.
//   2. Otherwise, render the legacy one-line text (with severity emoji,
//      blocked badge, deep link to dashboard + PR if known).
func (n *Notifier) SendAlert(p AlertPayload) error {
	if n.webhookURL == "" {
		n.log.Debug("no slack webhook configured, dropping alert")
		return nil
	}

	payload := n.buildPayload(p)
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal slack payload: %w", err)
	}

	resp, err := n.client.Post(n.webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("post slack webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned %s", resp.Status)
	}

	n.log.WithField("alert_id", p.AlertID).Info("sent slack alert")
	return nil
}

// buildPayload selects between the rich Block Kit card and the
// fallback one-liner.  Exposed for testing.
func (n *Notifier) buildPayload(p AlertPayload) map[string]any {
	if len(p.SlackCard) > 0 {
		var card slackCard
		if err := json.Unmarshal(p.SlackCard, &card); err == nil && len(card.Blocks) > 0 {
			alertURL := fmt.Sprintf("http://localhost:3000/alerts/%s", p.AlertID)
			// Always append a "View alert" action block so users land
			// in the dashboard regardless of what forensics emitted.
			blocks := append([]slackBlock{}, card.Blocks...)
			blocks = append(blocks, slackBlock{
				"type": "actions",
				"elements": []slackBlock{
					{
						"type":  "button",
						"text":  map[string]string{"type": "plain_text", "text": "View alert"},
						"url":   alertURL,
						"style": "primary",
					},
				},
			})
			text := card.Text
			if text == "" {
				text = n.renderFallbackText(p)
			}
			return map[string]any{
				"text":   text,   // accessibility fallback
				"blocks": blocks, // rendered when supported
			}
		}
		n.log.WithField("alert_id", p.AlertID).Warn("malformed slack_card; using fallback")
	}
	// Legacy one-line fallback.
	return map[string]any{"text": n.renderFallbackText(p)}
}

// renderFallbackText is the original one-line summary kept verbatim so
// existing callers that pass no SlackCard see the same output.
func (n *Notifier) renderFallbackText(p AlertPayload) string {
	emoji := map[string]string{
		"CRITICAL": ":rotating_light:",
		"HIGH":     ":warning:",
		"MEDIUM":   ":bangbang:",
		"LOW":      ":information_source:",
		"INFO":     ":speech_balloon:",
	}[p.Severity]
	if emoji == "" {
		emoji = ":question:"
	}
	blockedStr := ""
	if p.Blocked {
		blockedStr = " *(BLOCKED)*"
	}
	return fmt.Sprintf(
		"%s *Sentinel %s Alert*%s — `%s@%s` in `%s/%s` connected to `%s:%d` (score: %.2f) — <%s|View>",
		emoji, p.Severity, blockedStr,
		p.PackageName, p.PackageVersion,
		p.Namespace, p.ServiceName,
		p.DstIP, p.DstPort,
		p.Score,
		"http://localhost:3000/alerts/"+p.AlertID,
	)
}
