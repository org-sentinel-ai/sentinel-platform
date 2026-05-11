"use client";

import { useQuery } from "@tanstack/react-query";
import { servicesApi, type Service } from "@/lib/api";

export default function ServicesPage() {
  const { data, isLoading, error } = useQuery<Service[]>({
    queryKey: ["services"],
    queryFn: servicesApi.list,
  });

  if (isLoading) {
    return <div className="text-slate-400">Loading services…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }

  const services = data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Services</h1>
        <span className="text-sm text-slate-500">
          {services.length} discovered
        </span>
      </div>

      {services.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
          No services discovered yet. The agent will auto-register workloads as
          they emit telemetry.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {services.map((svc) => (
            <div
              key={svc.service_id}
              className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 hover:border-slate-700 transition"
            >
              <div className="flex items-center justify-between mb-2">
                <h3 className="font-semibold text-slate-100">
                  {svc.service_name}
                </h3>
                <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
                  {svc.primary_language || "unknown"}
                </span>
              </div>
              <div className="text-sm text-slate-400 mb-3">
                {svc.namespace} / {svc.service_id.slice(0, 8)}…
              </div>
              <div className="flex items-center gap-4 text-xs">
                <div className="text-slate-500">
                  Risk:{" "}
                  <span className="text-slate-300">
                    {(svc.risk_score ?? 0).toFixed(2)}
                  </span>
                </div>
                <div className="text-slate-500">
                  Alerts:{" "}
                  <span
                    className={
                      svc.open_alert_count > 0
                        ? "text-rose-400"
                        : "text-slate-300"
                    }
                  >
                    {svc.open_alert_count}
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
