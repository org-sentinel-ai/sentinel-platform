"use client";

import { useQuery } from "@tanstack/react-query";
import { kpiApi } from "@/lib/api";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

export default function KPIsPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["kpis"],
    queryFn: kpiApi.get,
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="KPIs" />
        <Card className="p-12 text-center text-muted-foreground">Loading KPIs…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="KPIs" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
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
      <PageHeader title="KPIs" />

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {metrics.map((m) => (
          <Card key={m.label}>
            <CardHeader>
              <CardTitle className="text-sm font-medium text-muted-foreground">
                {m.label}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold text-primary">{m.value}</div>
              <div className="text-xs text-muted-foreground mt-2">
                Target: {m.target}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
