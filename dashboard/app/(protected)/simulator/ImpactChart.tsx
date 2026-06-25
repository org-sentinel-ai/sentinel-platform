"use client";

import type { LatencyImpact } from "@/lib/api";

export function ImpactChart({ latency }: { latency: LatencyImpact }) {
  const baselineP50 = latency.baseline_p50 ?? 0;
  const baselineP99 = latency.baseline_p99 ?? 0;
  const simulatedP50 = latency.simulated_p50 ?? 0;
  const simulatedP99 = latency.simulated_p99 ?? 0;

  const maxVal = Math.max(baselineP50, baselineP99, simulatedP50, simulatedP99, 1);

  const barHeight = 24;
  const gap = 16;
  const chartHeight = barHeight * 4 + gap * 3 + 40;
  const chartWidth = 320;
  const leftPad = 80;
  const rightPad = 16;
  const barMaxWidth = chartWidth - leftPad - rightPad;

  function barWidth(val: number) {
    return (val / maxVal) * barMaxWidth;
  }

  const rows = [
    { label: "p50 baseline", value: baselineP50, color: "#34d399" }, // emerald-400
    { label: "p50 simulated", value: simulatedP50, color: "#fbbf24" }, // amber-400
    { label: "p99 baseline", value: baselineP99, color: "#10b981" }, // emerald-500
    { label: "p99 simulated", value: simulatedP99, color: "#f59e0b" }, // amber-500
  ];

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox={`0 0 ${chartWidth} ${chartHeight}`}
        className="w-full"
        style={{ maxWidth: chartWidth }}
        aria-label="Latency impact bar chart"
      >
        {rows.map((r, i) => {
          const y = 20 + i * (barHeight + gap);
          const bw = barWidth(r.value);
          return (
            <g key={r.label}>
              <text
                x={leftPad - 8}
                y={y + barHeight / 2 + 4}
                textAnchor="end"
                className="text-xs fill-slate-400"
                style={{ fontSize: 10 }}
              >
                {r.label}
              </text>
              <rect
                x={leftPad}
                y={y}
                width={Math.max(bw, 2)}
                height={barHeight}
                rx={4}
                fill={r.color}
                opacity={0.85}
              />
              <text
                x={leftPad + bw + 6}
                y={y + barHeight / 2 + 4}
                className="text-xs fill-slate-300"
                style={{ fontSize: 10 }}
              >
                {r.value.toFixed(1)}ms
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
