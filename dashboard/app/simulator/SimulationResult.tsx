"use client";

import type { SimulationResponse } from "@/lib/api";
import { ImpactChart } from "./ImpactChart";

export function SimulationResult({ result }: { result: SimulationResponse }) {
  const broken = result.broken_paths ?? [];
  const degraded = result.degraded_paths ?? [];
  const surviving = result.surviving_paths_count ?? 0;
  const latency = result.latency_impact;

  return (
    <div className="space-y-6">
      {/* Summary cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <SummaryCard
          title="Broken Paths"
          value={broken.length}
          variant="danger"
        />
        <SummaryCard
          title="Degraded Paths"
          value={degraded.length}
          variant="warning"
        />
        <SummaryCard
          title="Surviving Paths"
          value={surviving}
          variant="success"
        />
      </div>

      {/* Latency impact */}
      {latency && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">
            Predicted Latency Impact
          </h3>
          <ImpactChart latency={latency} />
        </div>
      )}

      {/* Broken paths */}
      {broken.length > 0 && (
        <div className="rounded-xl border border-rose-500/20 bg-rose-500/5 p-5">
          <h3 className="text-sm font-semibold text-rose-300 mb-3">
            Broken Paths ({broken.length})
          </h3>
          <ul className="space-y-2 max-h-64 overflow-auto pr-2">
            {broken.map((p, i) => (
              <li
                key={`${p.source}-${p.target}-${i}`}
                className="text-sm text-rose-200/80 flex items-center gap-2"
              >
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-rose-400" />
                <span className="font-mono text-xs text-rose-300/90">
                  {p.source}
                </span>
                <span className="text-rose-400/60">→</span>
                <span className="font-mono text-xs text-rose-300/90">
                  {p.target}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Degraded paths */}
      {degraded.length > 0 && (
        <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-5">
          <h3 className="text-sm font-semibold text-amber-300 mb-3">
            Degraded Paths ({degraded.length})
          </h3>
          <ul className="space-y-2 max-h-64 overflow-auto pr-2">
            {degraded.map((p, i) => (
              <li
                key={`${p.source}-${p.target}-${i}`}
                className="text-sm text-amber-200/80 flex items-center gap-2"
              >
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-amber-400" />
                <span className="font-mono text-xs text-amber-300/90">
                  {p.source}
                </span>
                <span className="text-amber-400/60">→</span>
                <span className="font-mono text-xs text-amber-300/90">
                  {p.target}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {broken.length === 0 && degraded.length === 0 && surviving === 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-slate-500 text-sm">
          No impact predicted. The selected action may not affect any known paths.
        </div>
      )}
    </div>
  );
}

function SummaryCard({
  title,
  value,
  variant,
}: {
  title: string;
  value: number;
  variant: "danger" | "warning" | "success";
}) {
  const variantClasses = {
    danger: "border-rose-500/20 bg-rose-500/10 text-rose-400",
    warning: "border-amber-500/20 bg-amber-500/10 text-amber-400",
    success: "border-emerald-500/20 bg-emerald-500/10 text-emerald-400",
  };

  return (
    <div className={`rounded-xl border p-5 ${variantClasses[variant]}`}>
      <div className="text-sm opacity-80 mb-1">{title}</div>
      <div className="text-3xl font-bold">{value}</div>
    </div>
  );
}
