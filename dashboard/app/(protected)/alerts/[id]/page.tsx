"use client";

import { useState } from "react";
import { useParams } from "next/navigation";
import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { alertsApi, type AlertDetail } from "@/lib/api";
import { BlockPolicyModal } from "@/components/BlockPolicyModal";
import { SafePinCard } from "@/components/SafePinCard";
import { DriftCallout } from "@/components/DriftCallout";
import { PostMortem } from "@/components/PostMortem";
import { useToast } from "@/components/Toast";

export default function AlertDetailPage() {
  const params = useParams();
  const id = params.id as string;
  const qc = useQueryClient();
  const { show } = useToast();
  const [blockOpen, setBlockOpen] = useState(false);

  const {
    data: alert,
    isLoading,
    error,
  } = useQuery({
    queryKey: ["alert", id],
    queryFn: () => alertsApi.get(id),
    enabled: Boolean(id),
  });

  const mutateAction = useMutation({
    mutationFn: async (kind: "ack" | "resolve" | "suppress") => {
      // Optimistic UI: flip status in cache, restore on error.
      const prev = qc.getQueryData<AlertDetail>(["alert", id]);
      if (prev) {
        const optimistic: AlertDetail = {
          ...prev,
          status:
            kind === "ack"
              ? "ACKNOWLEDGED"
              : kind === "resolve"
                ? "RESOLVED"
                : "SUPPRESSED",
        };
        qc.setQueryData(["alert", id], optimistic);
      }
      try {
        if (kind === "ack") await alertsApi.ack(id);
        else if (kind === "resolve") await alertsApi.resolve(id);
        else await alertsApi.suppress(id);
      } catch (err) {
        if (prev) qc.setQueryData(["alert", id], prev);
        throw err;
      }
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alert", id] });
    },
    onError: (err: Error) => {
      show({ kind: "error", message: err.message });
    },
  });

  if (isLoading) {
    return <div className="text-slate-400">Loading alert…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }
  if (!alert) {
    return <div className="text-slate-500">Alert not found</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">
          Alert {alert.alert_id.slice(0, 8)}
        </h1>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setBlockOpen(true)}
            className="px-3 py-1.5 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30 hover:bg-rose-500/20 transition text-sm"
            aria-haspopup="dialog"
          >
            Block this in the future
          </button>
          {alert.status === "OPEN" && (
            <button
              type="button"
              onClick={() => mutateAction.mutate("ack")}
              disabled={mutateAction.isPending}
              className="px-3 py-1.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20 hover:bg-amber-500/20 transition text-sm disabled:opacity-50"
            >
              Acknowledge
            </button>
          )}
          {alert.status !== "RESOLVED" && (
            <button
              type="button"
              onClick={() => mutateAction.mutate("resolve")}
              disabled={mutateAction.isPending}
              className="px-3 py-1.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20 transition text-sm disabled:opacity-50"
            >
              Resolve
            </button>
          )}
          {alert.status !== "SUPPRESSED" && (
            <button
              type="button"
              onClick={() => mutateAction.mutate("suppress")}
              disabled={mutateAction.isPending}
              className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700 transition text-sm disabled:opacity-50"
            >
              Suppress
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <DetailCard title="Overview">
          <DetailRow label="Severity" value={alert.severity} />
          <DetailRow label="Status" value={alert.status} />
          <DetailRow label="Anomaly Type" value={alert.anomaly_type || "—"} />
          <DetailRow label="Score" value={alert.score?.toFixed(2) || "—"} />
          <DetailRow label="Blocked" value={alert.blocked ? "Yes" : "No"} />
        </DetailCard>

        <DetailCard title="Attribution">
          <DetailRow label="Service" value={alert.service_name || "—"} />
          <DetailRow label="Namespace" value={alert.namespace || "—"} />
          <DetailRow
            label="Package"
            value={
              alert.package_name
                ? `${alert.package_name}@${alert.package_version || "?"}`
                : "—"
            }
          />
          <DetailRow label="Rule" value={alert.rule_name || "—"} />
        </DetailCard>

        <DetailCard title="Network">
          <DetailRow label="Destination IP" value={alert.dst_ip || "—"} />
          <DetailRow label="Destination CIDR" value={alert.dst_cidr || "—"} />
          <DetailRow
            label="Destination Port"
            value={alert.dst_port != null ? String(alert.dst_port) : "—"}
          />
        </DetailCard>

        <DetailCard title="Timeline">
          <DetailRow
            label="Created"
            value={new Date(alert.created_at).toLocaleString()}
          />
          <DetailRow
            label="Resolved"
            value={
              alert.resolved_at
                ? new Date(alert.resolved_at).toLocaleString()
                : "—"
            }
          />
          <DetailRow label="Assigned To" value={alert.assigned_to || "—"} />
        </DetailCard>
      </div>

      {/* Week 4 — Safe-Pin PR card */}
      {alert.safe_pin_patch ? (
        <SafePinCard
          patch={alert.safe_pin_patch}
          fallbackCiStatus={alert.safe_pin_ci_status ?? null}
        />
      ) : alert.safe_pin_pr_url ? (
        <SafePinCard
          patch={{
            pr_url: alert.safe_pin_pr_url,
            title: alert.safe_pin_pr_url,
            status: alert.safe_pin_pr_status ?? "open",
            ci_status: alert.safe_pin_ci_status ?? "unknown",
          }}
        />
      ) : null}

      {/* Week 4 — Capability drift callout */}
      {alert.drift ? (
        <DriftCallout
          declared={alert.declared_capabilities ?? []}
          observed={alert.observed_capabilities ?? []}
        />
      ) : null}

      {/* Week 5 — Post-mortem markdown */}
      {alert.post_mortem_md ? (
        <PostMortem markdown={alert.post_mortem_md} />
      ) : alert.post_mortem_url ? (
        <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
          <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wider">
            Post-mortem
          </h3>
          <a
            href={alert.post_mortem_url}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-2 inline-block text-sm text-emerald-400 underline decoration-dotted hover:text-emerald-300"
          >
            {alert.post_mortem_url}
          </a>
        </section>
      ) : null}

      <BlockPolicyModal
        open={blockOpen}
        onClose={() => setBlockOpen(false)}
        alert={alert}
      />
    </div>
  );
}

function DetailCard({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">
        {title}
      </h3>
      <div className="space-y-3">{children}</div>
    </div>
  );
}

function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between text-sm">
      <span className="text-slate-500">{label}</span>
      <span className="text-slate-200 break-all text-right">{value}</span>
    </div>
  );
}
