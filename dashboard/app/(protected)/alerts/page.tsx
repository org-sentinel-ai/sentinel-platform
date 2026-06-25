"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { alertsApi, API_BASE, type Alert } from "@/lib/api";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";
import { BellOff } from "lucide-react";

type LiveStatus = "connecting" | "live" | "disconnected";

export default function AlertsPage() {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({
    queryKey: ["alerts"],
    queryFn: alertsApi.list,
  });
  const alerts = data?.alerts ?? [];

  const [liveStatus, setLiveStatus] = useState<LiveStatus>("connecting");

  useEffect(() => {
    const url = `${API_BASE}/api/v1/alerts/stream`;
    const evtSource = new EventSource(url);

    evtSource.onopen = () => setLiveStatus("live");

    evtSource.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "new_alert" && msg.alert) {
          qc.setQueryData<{ alerts: Alert[]; total?: number } | undefined>(
            ["alerts"],
            (prev) => {
              if (!prev) return { alerts: [msg.alert] };
              return { ...prev, alerts: [msg.alert as Alert, ...prev.alerts] };
            },
          );
        }
      } catch {
        // Ignore parse errors.
      }
    };

    evtSource.onerror = () => {
      setLiveStatus("disconnected");
      evtSource.close();
    };

    return () => evtSource.close();
  }, [qc]);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Alerts" />
        <Card className="p-12 text-center text-muted-foreground">Loading alerts…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Alerts" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Alerts"
        actions={
          <div className="flex items-center gap-3">
            <LiveIndicator status={liveStatus} />
            <span className="text-sm text-muted-foreground">{alerts.length} total</span>
          </div>
        }
      />

      {alerts.length === 0 ? (
        <Card className="p-12 text-center text-muted-foreground flex flex-col items-center gap-2">
          <BellOff className="h-8 w-8" />
          <span>
            No alerts yet. Run{" "}
            <code className="text-primary">make inject-fake-event</code> to seed one.
          </span>
        </Card>
      ) : (
        <div className="rounded-xl border border-border overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="bg-muted/50 text-muted-foreground">
              <tr>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Service</th>
                <th className="px-4 py-3 font-medium">Package</th>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Score</th>
                <th className="px-4 py-3 font-medium">Blocked</th>
                <th className="px-4 py-3 font-medium">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {alerts.map((alert) => (
                <tr
                  key={alert.id}
                  className="hover:bg-muted/50 transition cursor-pointer"
                  onClick={() => {
                    window.location.href = `/alerts/${alert.id}`;
                  }}
                >
                  <td className="px-4 py-3">
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={alert.status} />
                  </td>
                  <td className="px-4 py-3 text-foreground">
                    {alert.service_name ? (
                      <Link
                        href={`/alerts/${alert.id}`}
                        className="hover:text-primary"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {alert.service_name}
                      </Link>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="px-4 py-3 text-foreground">
                    {alert.package_name ? (
                      <span>
                        {alert.package_name}@{alert.package_version || "?"}
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {alert.anomaly_type || "—"}
                  </td>
                  <td className="px-4 py-3 text-foreground">
                    {alert.score?.toFixed(2) || "—"}
                  </td>
                  <td className="px-4 py-3">
                    {alert.blocked ? (
                      <span className="text-emerald-400">Yes</span>
                    ) : (
                      <span className="text-muted-foreground">No</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {new Date(alert.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function LiveIndicator({ status }: { status: LiveStatus }) {
  const config: Record<LiveStatus, { dot: string; text: string; label: string }> = {
    connecting: {
      dot: "bg-amber-400 animate-pulse",
      text: "text-amber-400",
      label: "Connecting…",
    },
    live: {
      dot: "bg-emerald-400 animate-pulse",
      text: "text-emerald-400",
      label: "Live",
    },
    disconnected: {
      dot: "bg-rose-400",
      text: "text-rose-400",
      label: "Disconnected",
    },
  };
  const c = config[status];
  return (
    <div className="flex items-center gap-1.5 text-xs" aria-live="polite">
      <span aria-hidden="true" className={`w-2 h-2 rounded-full ${c.dot}`} />
      <span className={c.text}>{c.label}</span>
    </div>
  );
}
