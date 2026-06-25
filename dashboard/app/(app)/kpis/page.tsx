"use client";

import { useQuery } from "@tanstack/react-query";
import { kpiApi } from "@/lib/api";

export default function KPIsPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["kpis"],
    queryFn: kpiApi.get,
  });

  if (isLoading) {
    return <div className="text-slate-400">Loading KPIs…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }

  const metrics = [
    {
      label: "PRs merged within 7 days",
      value: data ? `${data.prs_merged_within_7_days_pct.toFixed(1)}%` : "—",
      target: "≥ 40%",
    },
    {
      label: "Kills flagged pre-install",
      value: data ? `${data.kills_flagged_pre_install_pct.toFixed(1)}%` : "—",
      target: "≥ 60%",
    },
    {
      label: "Pre-CVE count",
      value: data ? String(data.pre_cve_count) : "—",
      target: "≥ 1/month",
    },
    {
      label: "Install → first kill (days)",
      value: data ? `${data.avg_install_to_first_kill_days.toFixed(1)}` : "—",
      target: "≤ 14 days",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">KPIs</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {metrics.map((m) => (
          <div
            key={m.label}
            className="rounded-xl border border-slate-800 bg-slate-900/50 p-6"
          >
            <div className="text-sm text-slate-400 mb-1">{m.label}</div>
            <div className="text-3xl font-bold text-emerald-400">{m.value}</div>
            <div className="text-xs text-slate-500 mt-2">Target: {m.target}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
