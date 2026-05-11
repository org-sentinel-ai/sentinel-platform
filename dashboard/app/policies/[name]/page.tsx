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
    // Audit is best-effort; if the backend hasn't shipped it yet, fail soft.
    retry: false,
  });

  const del = useMutation({
    mutationFn: async () => {
      // Optimistic removal from the policies list.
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

  if (isLoading) return <div className="text-slate-400">Loading policy…</div>;
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }
  if (!policy) return <div className="text-slate-500">Policy not found</div>;

  const yamlText = policy.yaml ?? toYaml(policy);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold break-all">{policy.name}</h1>
          <div className="mt-1 text-xs text-slate-500">
            {policy.action} · created {new Date(policy.created_at).toLocaleString()}
            {policy.expires_at ? ` · expires ${new Date(policy.expires_at).toLocaleString()}` : ""}
          </div>
        </div>
        <button
          type="button"
          onClick={() => setConfirmOpen(true)}
          aria-haspopup="dialog"
          className="px-3 py-1.5 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30 hover:bg-rose-500/20 transition text-sm"
        >
          Delete policy
        </button>
      </div>

      <section
        aria-labelledby="yaml-title"
        className="rounded-xl border border-slate-800 bg-slate-900/50 p-5"
      >
        <h2
          id="yaml-title"
          className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-3"
        >
          YAML
        </h2>
        <CodeBlock code={yamlText} language="yaml" />
      </section>

      <section
        aria-labelledby="audit-title"
        className="rounded-xl border border-slate-800 bg-slate-900/50 p-5"
      >
        <h2
          id="audit-title"
          className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-3"
        >
          Audit log
        </h2>
        {audit.isLoading ? (
          <div className="text-sm text-slate-500">Loading audit log…</div>
        ) : audit.error || !audit.data ? (
          <div className="text-sm text-slate-500">No audit entries.</div>
        ) : audit.data.length === 0 ? (
          <div className="text-sm text-slate-500">No audit entries.</div>
        ) : (
          <ul className="space-y-2" role="list">
            {audit.data.map((e) => (
              <li
                key={e.id}
                className="rounded border border-slate-800 bg-slate-950 p-3"
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">
                    {e.action}
                  </span>
                  <span className="text-slate-500">
                    {e.actor} · {new Date(e.at).toLocaleString()}
                  </span>
                </div>
                {e.diff ? (
                  <pre className="mt-2 overflow-auto text-[11px] text-slate-400">
                    {e.diff}
                  </pre>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <Modal
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title="Delete policy?"
        footer={
          <>
            <button
              type="button"
              onClick={() => setConfirmOpen(false)}
              className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-700"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => del.mutate()}
              disabled={del.isPending}
              className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-sm text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
            >
              {del.isPending ? "Deleting…" : "Delete"}
            </button>
          </>
        }
      >
        <p className="text-sm text-slate-300">
          This will permanently delete <code className="text-slate-100">{policy.name}</code>.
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
