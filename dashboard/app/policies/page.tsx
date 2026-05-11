"use client";

import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { policiesApi, type Policy } from "@/lib/api";

export default function PoliciesPage() {
  const { data: policies, isLoading, error } = useQuery({
    queryKey: ["policies"],
    queryFn: policiesApi.list,
  });

  if (isLoading) {
    return <div className="text-slate-400">Loading policies…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }

  const rows = policies ?? [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Policies</h1>
        <span className="text-sm text-slate-500">{rows.length} total</span>
      </div>

      {rows.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
          No policies yet. Open any alert and click{" "}
          <span className="text-rose-300">Block this in the future</span> to
          create your first one.
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/80 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Match</th>
                <th className="px-4 py-3 font-medium">Action</th>
                <th className="px-4 py-3 font-medium">Created by</th>
                <th className="px-4 py-3 font-medium">Created</th>
                <th className="px-4 py-3 font-medium">Expires</th>
                <th className="px-4 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {rows.map((p) => (
                <tr key={p.name} className="hover:bg-slate-900/30 transition">
                  <td className="px-4 py-3 text-slate-200">
                    <Link
                      href={`/policies/${encodeURIComponent(p.name)}`}
                      className="hover:text-emerald-400"
                    >
                      {p.name}
                    </Link>
                  </td>
                  <td className="px-4 py-3 text-slate-400 font-mono text-xs">
                    {summarizeMatch(p)}
                  </td>
                  <td className="px-4 py-3">
                    <ActionBadge action={p.action} />
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {p.created_by || "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
                    {p.created_at
                      ? new Date(p.created_at).toLocaleString()
                      : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
                    {p.expires_at
                      ? new Date(p.expires_at).toLocaleString()
                      : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <PolicyStatusBadge policy={p} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function summarizeMatch(p: Policy): string {
  const m = p.match ?? {};
  const parts: string[] = [];
  if (m.service) parts.push(`service=${m.service}`);
  if (m.package) parts.push(`package=${m.package}`);
  if (m.dst_cidr) parts.push(`dst=${m.dst_cidr}`);
  if (m.dst_port != null) parts.push(`port=${m.dst_port}`);
  return parts.join(" ") || "*";
}

function ActionBadge({ action }: { action: string }) {
  const cls = (() => {
    switch (action) {
      case "block":
        return "bg-rose-500/10 text-rose-300 border-rose-500/30";
      case "alert":
        return "bg-amber-500/10 text-amber-300 border-amber-500/30";
      case "shadow":
        return "bg-slate-700 text-slate-300 border-slate-600";
      default:
        return "bg-slate-700 text-slate-300 border-slate-600";
    }
  })();
  return (
    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${cls}`}>
      {action}
    </span>
  );
}

function PolicyStatusBadge({ policy }: { policy: Policy }) {
  const status = computeStatus(policy);
  const cls =
    status === "active"
      ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
      : "bg-slate-700 text-slate-400 border-slate-600";
  return (
    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium border ${cls}`}>
      {status}
    </span>
  );
}

function computeStatus(p: Policy): "active" | "expired" {
  if (p.status === "expired") return "expired";
  if (p.expires_at && new Date(p.expires_at).getTime() < Date.now()) {
    return "expired";
  }
  return "active";
}
