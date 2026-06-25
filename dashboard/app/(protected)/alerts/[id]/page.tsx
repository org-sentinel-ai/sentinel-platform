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
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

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
    return (
      <div className="space-y-6">
        <PageHeader title="Alert" />
        <Card className="p-12 text-center text-muted-foreground">Loading alert…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Alert" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }
  if (!alert) {
    return (
      <div className="space-y-6">
        <PageHeader title="Alert" />
        <Card className="p-12 text-center text-muted-foreground">Alert not found</Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Alert ${alert.alert_id.slice(0, 8)}`}
        actions={
          <div className="flex flex-wrap gap-2">
            <Button
              variant="destructive"
              onClick={() => setBlockOpen(true)}
              aria-haspopup="dialog"
            >
              Block this in the future
            </Button>
            {alert.status === "OPEN" && (
              <Button
                variant="secondary"
                onClick={() => mutateAction.mutate("ack")}
                disabled={mutateAction.isPending}
              >
                Acknowledge
              </Button>
            )}
            {alert.status !== "RESOLVED" && (
              <Button
                onClick={() => mutateAction.mutate("resolve")}
                disabled={mutateAction.isPending}
              >
                Resolve
              </Button>
            )}
            {alert.status !== "SUPPRESSED" && (
              <Button
                variant="outline"
                onClick={() => mutateAction.mutate("suppress")}
                disabled={mutateAction.isPending}
              >
                Suppress
              </Button>
            )}
          </div>
        }
      />

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <CardTitle>Overview</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <DetailRow label="Severity" value={<SeverityBadge severity={alert.severity} />} />
            <DetailRow label="Status" value={<StatusBadge status={alert.status} />} />
            <DetailRow label="Anomaly Type" value={alert.anomaly_type || "—"} />
            <DetailRow label="Score" value={alert.score?.toFixed(2) || "—"} />
            <DetailRow label="Blocked" value={alert.blocked ? "Yes" : "No"} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Attribution</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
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
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Network</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <DetailRow label="Destination IP" value={alert.dst_ip || "—"} />
            <DetailRow label="Destination CIDR" value={alert.dst_cidr || "—"} />
            <DetailRow
              label="Destination Port"
              value={alert.dst_port != null ? String(alert.dst_port) : "—"}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Timeline</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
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
          </CardContent>
        </Card>
      </div>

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

      {alert.drift ? (
        <DriftCallout
          declared={alert.declared_capabilities ?? []}
          observed={alert.observed_capabilities ?? []}
        />
      ) : null}

      {alert.post_mortem_md ? (
        <PostMortem markdown={alert.post_mortem_md} />
      ) : alert.post_mortem_url ? (
        <Card>
          <CardHeader>
            <CardTitle>Post-mortem</CardTitle>
          </CardHeader>
          <CardContent>
            <a
              href={alert.post_mortem_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-block text-sm text-primary underline decoration-dotted hover:text-primary/80"
            >
              {alert.post_mortem_url}
            </a>
          </CardContent>
        </Card>
      ) : null}

      <BlockPolicyModal
        open={blockOpen}
        onClose={() => setBlockOpen(false)}
        alert={alert}
      />
    </div>
  );
}

function DetailRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex justify-between text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className="text-foreground break-all text-right">{value}</span>
    </div>
  );
}
