"use client";

import { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { policiesApi, type Policy, type PolicyAuditEntry } from "@/lib/api";
import { CodeBlock } from "@/components/CodeBlock";
import { Modal } from "@/components/Modal";
import { useToast } from "@/components/Toast";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

export default function PolicyDetailPage() {
  const params = useParams();
  const name = decodeURIComponent(params.name as string);
  const router = useRouter();
  const { show } = useToast();
  const qc = useQueryClient();
  const [confirmOpen, setConfirmOpen] = useState(false);

  const {
    data: policy,
    isLoading,
    error,
  } = useQuery<Policy>({
    queryKey: ["policy", name],
    queryFn: () => policiesApi.get(name),
  });

  const audit = useQuery<PolicyAuditEntry[]>({
    queryKey: ["policy-audit", name],
    queryFn: () => policiesApi.audit(name),
    retry: false,
  });

  const del = useMutation({
    mutationFn: async () => {
      const prev = qc.getQueryData<Policy[]>(["policies"]);
      if (prev) {
        qc.setQueryData<Policy[]>(
          ["policies"],
          prev.filter((p) => p.name !== name),
        );
      }
      try {
        await policiesApi.delete(name);
      } catch (err) {
        if (prev) qc.setQueryData(["policies"], prev);
        throw err;
      }
    },
    onSuccess: () => {
      show({ kind: "success", message: `Deleted policy "${name}"` });
      qc.invalidateQueries({ queryKey: ["policies"] });
      router.push("/policies");
    },
    onError: (err: Error) => {
      show({ kind: "error", message: `Delete failed: ${err.message}` });
      setConfirmOpen(false);
    },
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Policy" />
        <Card className="p-12 text-center text-muted-foreground">Loading policy…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Policy" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }
  if (!policy) {
    return (
      <div className="space-y-6">
        <PageHeader title="Policy" />
        <Card className="p-12 text-center text-muted-foreground">Policy not found</Card>
      </div>
    );
  }

  const yamlText = policy.yaml ?? toYaml(policy);

  return (
    <div className="space-y-6">
      <PageHeader
        title={policy.name}
        description={`${policy.action} · created ${new Date(policy.created_at).toLocaleString()}${policy.expires_at ? ` · expires ${new Date(policy.expires_at).toLocaleString()}` : ""}`}
        actions={
          <Button
            variant="destructive"
            onClick={() => setConfirmOpen(true)}
            aria-haspopup="dialog"
          >
            Delete policy
          </Button>
        }
      />

      <Card>
        <CardHeader>
          <CardTitle>YAML</CardTitle>
        </CardHeader>
        <CardContent>
          <CodeBlock code={yamlText} language="yaml" />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Audit log</CardTitle>
        </CardHeader>
        <CardContent>
          {audit.isLoading ? (
            <div className="text-sm text-muted-foreground">Loading audit log…</div>
          ) : audit.error || !audit.data ? (
            <div className="text-sm text-muted-foreground">No audit entries.</div>
          ) : audit.data.length === 0 ? (
            <div className="text-sm text-muted-foreground">No audit entries.</div>
          ) : (
            <ul className="space-y-2" role="list">
              {audit.data.map((e) => (
                <li
                  key={e.id}
                  className="rounded border border-border bg-background p-3"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-foreground font-medium">
                      {e.action}
                    </span>
                    <span className="text-muted-foreground">
                      {e.actor} · {new Date(e.at).toLocaleString()}
                    </span>
                  </div>
                  {e.diff ? (
                    <pre className="mt-2 overflow-auto text-[11px] text-muted-foreground">
                      {e.diff}
                    </pre>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Modal
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title="Delete policy?"
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={() => del.mutate()}
              disabled={del.isPending}
            >
              {del.isPending ? "Deleting…" : "Delete"}
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted-foreground">
          This will permanently delete <code className="text-foreground">{policy.name}</code>.
          Enforcement will stop immediately.
        </p>
      </Modal>
    </div>
  );
}

function toYaml(p: Policy): string {
  const lines: string[] = [];
  lines.push("apiVersion: sentinel.ai/v1");
  lines.push("kind: SentinelPolicy");
  lines.push("metadata:");
  lines.push(`  name: ${p.name}`);
  if (p.created_at) lines.push(`  createdAt: ${p.created_at}`);
  if (p.expires_at) lines.push(`  expiresAt: ${p.expires_at}`);
  if (p.created_by) lines.push(`  createdBy: ${p.created_by}`);
  lines.push("spec:");
  lines.push(`  action: ${p.action}`);
  lines.push("  match:");
  const m = p.match ?? {};
  if (m.service) lines.push(`    service: ${m.service}`);
  if (m.package) lines.push(`    package: ${m.package}`);
  if (m.dst_cidr) lines.push(`    dstCidr: ${m.dst_cidr}`);
  if (m.dst_port != null) lines.push(`    dstPort: ${m.dst_port}`);
  if (!m.service && !m.package && !m.dst_cidr && m.dst_port == null) {
    lines.push("    {}");
  }
  return lines.join("\n") + "\n";
}
