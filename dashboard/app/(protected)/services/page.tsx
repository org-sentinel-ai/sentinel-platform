"use client";

import { useQuery } from "@tanstack/react-query";
import { servicesApi, type Service } from "@/lib/api";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

export default function ServicesPage() {
  const { data, isLoading, error } = useQuery<Service[]>({
    queryKey: ["services"],
    queryFn: servicesApi.list,
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Services" />
        <Card className="p-12 text-center text-muted-foreground">Loading services…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Services" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }

  const services = data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Services"
        description={`${services.length} discovered`}
      />

      {services.length === 0 ? (
        <Card className="p-12 text-center text-muted-foreground">
          No services discovered yet. The agent will auto-register workloads as
          they emit telemetry.
        </Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {services.map((svc) => (
            <Card key={svc.service_id} className="hover:border-border/80 transition">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base">{svc.service_name}</CardTitle>
                  <span className="text-xs px-2 py-0.5 rounded-md bg-muted/50 text-muted-foreground border border-border">
                    {svc.primary_language || "unknown"}
                  </span>
                </div>
                <CardDescription>
                  {svc.namespace} / {svc.service_id.slice(0, 8)}…
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="flex items-center gap-4 text-xs">
                  <div className="text-muted-foreground">
                    Risk:{" "}
                    <span className="text-foreground">
                      {(svc.risk_score ?? 0).toFixed(2)}
                    </span>
                  </div>
                  <div className="text-muted-foreground">
                    Alerts:{" "}
                    <span
                      className={
                        svc.open_alert_count > 0
                          ? "text-rose-400"
                          : "text-foreground"
                      }
                    >
                      {svc.open_alert_count}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
