"use client";

import { useState } from "react";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import {
  fetchAlertForReport,
  type IncidentReport,
  type GraphPayload,
  type BlastRadiusResponse,
} from "@/lib/api";
import { generateIncidentPDF } from "@/lib/pdf";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";
import { useToast } from "@/components/Toast";

export default function ReportDetailPage() {
  const params = useParams();
  const id = params.id as string;
  const { show } = useToast();
  const [downloading, setDownloading] = useState(false);

  const {
    data: report,
    isLoading,
    error,
  } = useQuery({
    queryKey: ["report", id],
    queryFn: () => fetchAlertForReport(id),
    enabled: Boolean(id),
  });

  async function handleDownload() {
    if (!report) return;
    setDownloading(true);
    try {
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
      setDownloading(false);
    }
  }

  if (isLoading)
    return <div className="text-slate-400">Loading report…</div>;
  if (error)
    return <div className="text-rose-400">Error: {(error as Error).message}</div>;
  if (!report) return <div className="text-slate-500">Report not found</div>;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Incident Report</h1>
        <button
          type="button"
          onClick={handleDownload}
          disabled={downloading}
          className="px-3 py-1.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20 transition text-sm disabled:opacity-50"
        >
          {downloading ? "Generating PDF…" : "Download PDF"}
        </button>
      </div>

      <ReportContent report={report} />
    </div>
  );
}

function ReportContent({ report }: { report: IncidentReport }) {
  const { alert, events, graph, blastRadius, mttrSeconds } = report;

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          Executive Summary
        </h2>
        <table className="w-full text-sm text-left">
          <tbody className="divide-y divide-slate-800">
            <SummaryRow label="Severity" value={alert.severity} />
            <SummaryRow label="Service" value={alert.service_name || "—"} />
            <SummaryRow
              label="Package"
              value={
                alert.package_name
                  ? `${alert.package_name}@${alert.package_version || "?"}`
                  : "—"
              }
            />
            <SummaryRow
              label="Timestamp"
              value={new Date(alert.created_at).toLocaleString()}
            />
            <SummaryRow label="Status" value={alert.status} />
            <SummaryRow
              label="Blocked"
              value={alert.blocked ? "Yes" : "No"}
            />
          </tbody>
        </table>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          Timeline
        </h2>
        <div className="space-y-3">
          {events.map((ev, idx) => (
            <div key={idx} className="flex gap-3 text-sm">
              <span className="text-slate-500 shrink-0 w-40">
                {new Date(ev.time).toLocaleString()}
              </span>
              <span className="text-slate-200">{ev.label}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          Blast Radius
        </h2>
        <div className="overflow-auto">
          <BlastRadiusSVG graph={graph} blastRadius={blastRadius} />
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          Remediation
        </h2>
        {alert.safe_pin_patch ? (
          <div className="space-y-2 text-sm">
            <div className="flex justify-between">
              <span className="text-slate-500">PR</span>
              <a
                href={alert.safe_pin_patch.pr_url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-emerald-400 underline decoration-dotted hover:text-emerald-300"
              >
                {alert.safe_pin_patch.title}
              </a>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">Status</span>
              <span className="text-slate-200">
                {alert.safe_pin_patch.status}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">CI</span>
              <span className="text-slate-200">
                {alert.safe_pin_patch.ci_status ?? "—"}
              </span>
            </div>
            {alert.safe_pin_patch.files_changed &&
              alert.safe_pin_patch.files_changed.length > 0 && (
                <div className="mt-2">
                  <span className="text-slate-500">Files changed:</span>
                  <ul className="mt-1 space-y-1">
                    {alert.safe_pin_patch.files_changed.map((f) => (
                      <li
                        key={f}
                        className="font-mono text-xs text-slate-300 bg-slate-800 px-2 py-1 rounded"
                      >
                        {f}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
          </div>
        ) : (
          <p className="text-sm text-slate-500">No Safe-Pin patch available.</p>
        )}
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
          MTTR Estimate
        </h2>
        <p className="text-sm text-slate-200">{formatMTTR(mttrSeconds)}</p>
      </section>

      {alert.post_mortem_md && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
          <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
            Post-mortem
          </h2>
          <article className="prose-sentinel">
            <ReactMarkdown
              remarkPlugins={[remarkGfm]}
              rehypePlugins={[rehypeSanitize]}
            >
              {alert.post_mortem_md}
            </ReactMarkdown>
          </article>
        </section>
      )}
    </div>
  );
}

function SummaryRow({ label, value }: { label: string; value: string }) {
  return (
    <tr>
      <td className="py-2 text-slate-500 w-1/2">{label}</td>
      <td className="py-2 text-slate-200 text-right">{value}</td>
    </tr>
  );
}

function BlastRadiusSVG({
  graph,
  blastRadius,
}: {
  graph?: GraphPayload;
  blastRadius?: BlastRadiusResponse;
}) {
  if (!graph || graph.nodes.length === 0) {
    return <div className="text-xs text-slate-500">No graph data available.</div>;
  }

  const width = 600;
  const height = 240;
  const cx = width / 2;
  const cy = height / 2;
  const radius = 80;
  const sourceId = blastRadius?.from ?? graph.nodes[0].id;
  const reachable = new Set(blastRadius?.reachable_node_ids ?? []);
  const positions = new Map<string, { x: number; y: number }>();
  const sourceNode =
    graph.nodes.find((n) => n.id === sourceId) ?? graph.nodes[0];
  positions.set(sourceNode.id, { x: cx, y: cy });

  const others = graph.nodes.filter((n) => n.id !== sourceNode.id);
  others.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / Math.max(others.length, 1);
    positions.set(node.id, {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    });
  });

  const nodeColor = (id: string) => {
    if (id === sourceNode.id) return "#34d399";
    if (reachable.has(id)) return "#f43f5e";
    return "#64748b";
  };

  return (
    <svg
      width="100%"
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      xmlns="http://www.w3.org/2000/svg"
      className="bg-slate-900 rounded-lg border border-slate-800"
    >
      {graph.edges.map((edge, i) => {
        const s = positions.get(edge.source);
        const t = positions.get(edge.target);
        if (!s || !t) return null;
        return (
          <line
            key={`e-${i}`}
            x1={s.x}
            y1={s.y}
            x2={t.x}
            y2={t.y}
            stroke="#334155"
            strokeWidth={1}
          />
        );
      })}
      {graph.nodes.map((node) => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        return (
          <g key={node.id}>
            <circle
              cx={pos.x}
              cy={pos.y}
              r={6}
              fill={nodeColor(node.id)}
              stroke="#0f172a"
              strokeWidth={2}
            />
            <text
              x={pos.x}
              y={pos.y + 18}
              fill="#94a3b8"
              fontSize={10}
              textAnchor="middle"
              fontFamily="sans-serif"
            >
              {node.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function formatMTTR(seconds?: number): string {
  if (seconds == null) return "Ongoing";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const parts: string[] = [];
  if (h > 0) parts.push(`${h}h`);
  if (m > 0) parts.push(`${m}m`);
  if (s > 0 || parts.length === 0) parts.push(`${s}s`);
  return parts.join(" ");
}
