"use client";

import { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { alertsApi, fetchAlertForReport, type Alert } from "@/lib/api";
import { generateIncidentPDF } from "@/lib/pdf";
import { useToast } from "@/components/Toast";
import { SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";
import { FileText } from "lucide-react";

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

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Incident Reports" />
        <Card className="p-12 text-center text-muted-foreground">Loading reports…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Incident Reports" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Incident Reports"
        actions={
          <div className="flex flex-wrap gap-3">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded bg-background border border-border text-foreground text-sm px-3 py-1.5"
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
              className="rounded bg-background border border-border text-foreground text-sm px-3 py-1.5"
            />
            <input
              type="date"
              value={dateTo}
              onChange={(e) => setDateTo(e.target.value)}
              className="rounded bg-background border border-border text-foreground text-sm px-3 py-1.5"
            />
          </div>
        }
      />

      <div className="rounded-xl border border-border overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>ID</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Service</TableHead>
              <TableHead>Package</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="text-muted-foreground text-center py-6">
                  <div className="flex flex-col items-center gap-2">
                    <FileText className="h-6 w-6" />
                    No incidents match the filters.
                  </div>
                </TableCell>
              </TableRow>
            )}
            {filtered.map((alert) => (
              <TableRow key={alert.id}>
                <TableCell className="font-mono text-foreground">
                  {alert.alert_id.slice(0, 8)}
                </TableCell>
                <TableCell>
                  <SeverityBadge severity={alert.severity} />
                </TableCell>
                <TableCell className="text-foreground">
                  {alert.service_name || "—"}
                </TableCell>
                <TableCell className="text-foreground">
                  {alert.package_name
                    ? `${alert.package_name}@${alert.package_version || "?"}`
                    : "—"}
                </TableCell>
                <TableCell className="text-muted-foreground">
                  {new Date(alert.created_at).toLocaleString()}
                </TableCell>
                <TableCell className="text-right">
                  <div className="flex items-center justify-end gap-2">
                    <Link
                      href={`/reports/${alert.id}`}
                      className="inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 border border-input bg-background shadow-sm hover:bg-accent hover:text-accent-foreground h-8 rounded-md px-3 text-xs"
                    >
                      View HTML
                    </Link>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleDownload(alert.id)}
                      disabled={downloadingId === alert.id}
                    >
                      {downloadingId === alert.id ? "…" : "Download PDF"}
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
