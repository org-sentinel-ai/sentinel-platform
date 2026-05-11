"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { alertsApi, API_BASE, type Alert } from "@/lib/api";

type LiveStatus = "connecting" | "live" | "disconnected";

export default function AlertsPage() {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({
    queryKey: ["alerts"],
    queryFn: alertsApi.list,
  });
  const alerts = data?.alerts ?? [];

  const [liveStatus, setLiveStatus] = useState<LiveStatus>("connecting");

  // SSE live stream — push new alerts into the cache as they arrive.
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
    return <div className="text-slate-400">Loading alerts…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Alerts</h1>
        <div className="flex items-center gap-3">
          <LiveIndicator status={liveStatus} />
          <span className="text-sm text-slate-500">{alerts.length} total</span>
        </div>
      </div>

      {alerts.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
          No alerts yet. Run{" "}
          <code className="text-emerald-400">make inject-fake-event</code> to
          seed one.
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/80 text-slate-400">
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
            <tbody className="divide-y divide-slate-800">
              {alerts.map((alert) => (
                <tr
                  key={alert.id}
                  className="hover:bg-slate-900/30 transition cursor-pointer"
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
                  <td className="px-4 py-3 text-slate-300">
                    {alert.service_name ? (
                      <Link
                        href={`/alerts/${alert.id}`}
                        className="hover:text-emerald-400"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {alert.service_name}
                      </Link>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {alert.package_name ? (
                      <span>
                        {alert.package_name}@{alert.package_version || "?"}
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {alert.anomaly_type || "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-300">
                    {alert.score?.toFixed(2) || "—"}
                  </td>
                  <td className="px-4 py-3">
                    {alert.blocked ? (
                      <span className="text-emerald-400">Yes</span>
                    ) : (
                      <span className="text-slate-500">No</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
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

function SeverityBadge({ severity }: { severity: string }) {
  const classes: Record<string, string> = {
    CRITICAL: "bg-rose-500/10 text-rose-400 border-rose-500/20",
    HIGH: "bg-orange-500/10 text-orange-400 border-orange-500/20",
    MEDIUM: "bg-amber-500/10 text-amber-400 border-amber-500/20",
    LOW: "bg-sky-500/10 text-sky-400 border-sky-500/20",
    INFO: "bg-slate-700 text-slate-300 border-slate-600",
  };
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${
        classes[severity] || classes.INFO
      }`}
    >
      {severity}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const classes: Record<string, string> = {
    OPEN: "bg-rose-500/10 text-rose-400 border-rose-500/20",
    ACKNOWLEDGED: "bg-amber-500/10 text-amber-400 border-amber-500/20",
    SUPPRESSED: "bg-slate-700 text-slate-300 border-slate-600",
    RESOLVED: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  };
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${
        classes[status] || classes.SUPPRESSED
      }`}
    >
      {status}
    </span>
  );
}
