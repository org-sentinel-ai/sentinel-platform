"use client";

import { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { alertsApi, fetchAlertForReport, type Alert } from "@/lib/api";
import { generateIncidentPDF } from "@/lib/pdf";
import { useToast } from "@/components/Toast";

export default function ReportsPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["reports-alerts"],
    queryFn: () => alertsApi.list(),
  });
  const { show } = useToast();
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");

  const alerts = data?.alerts ?? [];

  const filtered = alerts.filter((alert) => {
    if (severityFilter && alert.severity !== severityFilter) return false;
    const created = new Date(alert.created_at).getTime();
    if (dateFrom && created < new Date(dateFrom).getTime()) return false;
    if (dateTo && created > new Date(dateTo).getTime()) return false;
    return true;
  });

  async function handleDownload(id: string) {
    setDownloadingId(id);
    try {
      const report = await fetchAlertForReport(id);
      const blob = await generateIncidentPDF(report);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinel-report-${id}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      show({ kind: "error", message: (err as Error).message });
    } finally {
      setDownloadingId(null);
    }
  }

  if (isLoading) return <div className="text-slate-400">Loading reports…</div>;
  if (error)
    return <div className="text-rose-400">Error: {(error as Error).message}</div>;

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Incident Reports</h1>

      <div className="flex flex-wrap gap-3">
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded bg-slate-900 border border-slate-700 text-slate-200 text-sm px-3 py-1.5"
        >
          <option value="">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          className="rounded bg-slate-900 border border-slate-700 text-slate-200 text-sm px-3 py-1.5"
        />
        <input
          type="date"
          value={dateTo}
          onChange={(e) => setDateTo(e.target.value)}
          className="rounded bg-slate-900 border border-slate-700 text-slate-200 text-sm px-3 py-1.5"
        />
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-800 text-slate-400 uppercase text-xs">
            <tr>
              <th className="px-4 py-3">ID</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Service</th>
              <th className="px-4 py-3">Package</th>
              <th className="px-4 py-3">Created</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {filtered.length === 0 && (
              <tr>
                <td
                  colSpan={6}
                  className="px-4 py-6 text-slate-500 text-center"
                >
                  No incidents match the filters.
                </td>
              </tr>
            )}
            {filtered.map((alert) => (
              <tr
                key={alert.id}
                className="hover:bg-slate-800/50 transition"
              >
                <td className="px-4 py-3 font-mono text-slate-300">
                  {alert.alert_id.slice(0, 8)}
                </td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={alert.severity} />
                </td>
                <td className="px-4 py-3 text-slate-200">
                  {alert.service_name || "—"}
                </td>
                <td className="px-4 py-3 text-slate-200">
                  {alert.package_name
                    ? `${alert.package_name}@${alert.package_version || "?"}`
                    : "—"}
                </td>
                <td className="px-4 py-3 text-slate-400">
                  {new Date(alert.created_at).toLocaleString()}
                </td>
                <td className="px-4 py-3 text-right">
                  <div className="flex items-center justify-end gap-2">
                    <Link
                      href={`/reports/${alert.id}`}
                      className="px-2 py-1 rounded border border-slate-700 text-slate-300 hover:bg-slate-800 transition text-xs"
                    >
                      View HTML
                    </Link>
                    <button
                      type="button"
                      onClick={() => handleDownload(alert.id)}
                      disabled={downloadingId === alert.id}
                      className="px-2 py-1 rounded border border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/10 transition text-xs disabled:opacity-50"
                    >
                      {downloadingId === alert.id ? "…" : "Download PDF"}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const color =
    severity === "CRITICAL"
      ? "text-rose-400 bg-rose-500/10 border-rose-500/20"
      : severity === "HIGH"
        ? "text-amber-400 bg-amber-500/10 border-amber-500/20"
        : severity === "MEDIUM"
          ? "text-yellow-400 bg-yellow-500/10 border-yellow-500/20"
          : "text-slate-400 bg-slate-800 border-slate-700";
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-xs border ${color}`}
    >
      {severity}
    </span>
  );
}
