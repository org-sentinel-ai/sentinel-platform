package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/sentinel-ai/sentinel/control-plane/internal/alerts"
	"github.com/sentinel-ai/sentinel/control-plane/internal/clickhouse"
	"github.com/sentinel-ai/sentinel/control-plane/internal/drift"
	forensicsclient "github.com/sentinel-ai/sentinel/control-plane/internal/forensics_client"
	"github.com/sentinel-ai/sentinel/control-plane/internal/slack"
	"github.com/sirupsen/logrus"
)

func ingestEventHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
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
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}

		ctx := r.Context()

		// 1. Suppression check (downgrade severity, don't fire Slack).
		suppressed, err := deps.Suppressions.IsSuppressed(ctx,
			req.ServiceName, req.Namespace, req.PackageName, req.DstIP, req.DstPort,
		)
		if err != nil {
			logrus.WithError(err).Warn("suppression check failed")
		}

		// 2. Novelty detection.
		result, err := deps.Novelty.Check(ctx,
			req.ServiceName, req.Namespace, req.PackageName, req.DstIP, req.DstPort,
		)
		if err != nil {
			logrus.WithError(err).Warn("novelty check failed")
		}

		if result == nil || !result.IsNovel {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"novel": false})
			return
		}

		// 3. Capability-drift cross-check.
		severity := "HIGH"
		driftFlag := false
		if deps.Drift != nil {
			d, derr := deps.Drift.Evaluate(ctx, drift.EventFacts{
				Ecosystem:     req.Language,
				Package:       req.PackageName,
				Version:       req.PackageVersion,
				SyscallName:   req.SyscallName,
				HasNetworkDst: req.DstIP != "" && req.DstPort != 0,
			})
			if derr != nil {
				logrus.WithError(derr).Warn("drift evaluation failed")
			} else if d.Drift {
				driftFlag = true
				severity = drift.BumpSeverity(severity)
			}
		}

		// Suppressions downgrade severity to INFO.
		fireSlack := !suppressed
		if suppressed {
			severity = "INFO"
		}

		// 4. Persist the alert.
		alert := &alerts.Alert{
			AlertID:        uuid.New().String(),
			Severity:       severity,
			Status:         "OPEN",
			RuleName:       strPtr("NoveltyDetection"),
			RuleID:         strPtr("novelty-001"),
			ServiceName:    &req.ServiceName,
			Namespace:      &req.Namespace,
			PackageName:    &req.PackageName,
			PackageVersion: &req.PackageVersion,
			AnomalyType:    strPtr("novelty"),
			Score:          floatPtr(0.95),
			Blocked:        false,
			Drift:          driftFlag,
		}
		if err := deps.AlertStore.Create(ctx, alert); err != nil {
			logrus.WithError(err).Error("failed to create alert")
			writeErr(w, http.StatusInternalServerError, "alert_persist_failed", err.Error())
			return
		}

		// 5. Broadcast over SSE.
		payload, _ := json.Marshal(map[string]interface{}{
			"type":  "new_alert",
			"alert": alert,
			"ts":    time.Now().Unix(),
		})
		globalBroadcaster.broadcast(payload)

		// 6. Slack notification (suppressed alerts skip Slack).
		if fireSlack && deps.Slack != nil {
			_ = deps.Slack.SendAlert(slack.AlertPayload{
				AlertID:        alert.AlertID,
				Severity:       alert.Severity,
				ServiceName:    req.ServiceName,
				Namespace:      req.Namespace,
				PackageName:    req.PackageName,
				PackageVersion: req.PackageVersion,
				DstIP:          req.DstIP,
				DstPort:        req.DstPort,
				Blocked:        false,
				Score:          0.95,
			})
		}

		// 7. Async forensics enrichment.
		if deps.Forensics != nil {
			deps.Forensics.Enqueue(forensicsclient.AlertEnvelope{
				AlertID:        alert.AlertID,
				Severity:       alert.Severity,
				ServiceName:    req.ServiceName,
				Namespace:      req.Namespace,
				PackageName:    req.PackageName,
				PackageVersion: req.PackageVersion,
				DstIP:          req.DstIP,
				DstPort:        req.DstPort,
				SyscallName:    req.SyscallName,
				Drift:          driftFlag,
			})
		}

		// 8. Fire-and-forget ClickHouse write for event-time analytics.
		if deps.ClickHouse != nil {
			go func() {
				if err := deps.ClickHouse.InsertEvent(clickhouse.EventRow{
					EventID:     req.EventID,
					Timestamp:   time.Now().UTC(),
					ServiceName: req.ServiceName,
					Namespace:   req.Namespace,
					PackageName: req.PackageName,
					DstIP:       req.DstIP,
					DstPort:     req.DstPort,
					SyscallName: req.SyscallName,
					Severity:    severity,
					Score:       0.95,
				}); err != nil {
					logrus.WithError(err).Warn("clickhouse insert failed")
				}
			}()
		}

		// 9. Forward anonymised events to SaaS control plane (privacy boundary).
		if deps.SaaSURL != "" {
			go func() {
				if err := forwardToSaaS(deps.SaaSURL, req); err != nil {
					logrus.WithError(err).Warn("saas forward failed")
				}
			}()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"novel":      true,
			"alert_id":   alert.AlertID,
			"severity":   alert.Severity,
			"drift":      driftFlag,
			"suppressed": suppressed,
		})
	}
}
