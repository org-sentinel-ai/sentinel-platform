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
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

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

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Incident Report" />
        <Card className="p-12 text-center text-muted-foreground">Loading report…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Incident Report" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }
  if (!report) {
    return (
      <div className="space-y-6">
        <PageHeader title="Incident Report" />
        <Card className="p-12 text-center text-muted-foreground">Report not found</Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Incident Report"
        actions={
          <Button
            onClick={handleDownload}
            disabled={downloading}
          >
            {downloading ? "Generating PDF…" : "Download PDF"}
          </Button>
        }
      />

      <ReportContent report={report} />
    </div>
  );
}

function ReportContent({ report }: { report: IncidentReport }) {
  const { alert, events, graph, blastRadius, mttrSeconds } = report;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Executive Summary</CardTitle>
        </CardHeader>
        <CardContent>
          <table className="w-full text-sm text-left">
            <tbody className="divide-y divide-border">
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
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Timeline</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {events.map((ev, idx) => (
              <div key={idx} className="flex gap-3 text-sm">
                <span className="text-muted-foreground shrink-0 w-40">
                  {new Date(ev.time).toLocaleString()}
                </span>
                <span className="text-foreground">{ev.label}</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Blast Radius</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-auto">
            <BlastRadiusSVG graph={graph} blastRadius={blastRadius} />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Remediation</CardTitle>
        </CardHeader>
        <CardContent>
          {alert.safe_pin_patch ? (
            <div className="space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-muted-foreground">PR</span>
                <a
                  href={alert.safe_pin_patch.pr_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-primary underline decoration-dotted hover:text-primary/80"
                >
                  {alert.safe_pin_patch.title}
                </a>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Status</span>
                <span className="text-foreground">
                  {alert.safe_pin_patch.status}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">CI</span>
                <span className="text-foreground">
                  {alert.safe_pin_patch.ci_status ?? "—"}
                </span>
              </div>
              {alert.safe_pin_patch.files_changed &&
                alert.safe_pin_patch.files_changed.length > 0 && (
                  <div className="mt-2">
                    <span className="text-muted-foreground">Files changed:</span>
                    <ul className="mt-1 space-y-1">
                      {alert.safe_pin_patch.files_changed.map((f) => (
                        <li
                          key={f}
                          className="font-mono text-xs text-foreground bg-muted/50 px-2 py-1 rounded"
                        >
                          {f}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">No Safe-Pin patch available.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>MTTR Estimate</CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-foreground">{formatMTTR(mttrSeconds)}</p>
        </CardContent>
      </Card>

      {alert.post_mortem_md && (
        <Card>
          <CardHeader>
            <CardTitle>Post-mortem</CardTitle>
          </CardHeader>
          <CardContent>
            <article className="prose-sentinel">
              <ReactMarkdown
                remarkPlugins={[remarkGfm]}
                rehypePlugins={[rehypeSanitize]}
              >
                {alert.post_mortem_md}
              </ReactMarkdown>
            </article>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function SummaryRow({ label, value }: { label: string; value: string }) {
  return (
    <tr>
      <td className="py-2 text-muted-foreground w-1/2">{label}</td>
      <td className="py-2 text-foreground text-right">{value}</td>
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
    return <div className="text-xs text-muted-foreground">No graph data available.</div>;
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
      className="bg-card rounded-lg border border-border"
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
            stroke="hsl(var(--border))"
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
              stroke="hsl(var(--background))"
              strokeWidth={2}
            />
            <text
              x={pos.x}
              y={pos.y + 18}
              fill="hsl(var(--muted-foreground))"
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
