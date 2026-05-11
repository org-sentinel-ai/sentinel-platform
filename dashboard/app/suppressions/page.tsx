"use client";

import { useState } from "react";
import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  suppressionsApi,
  type CreateSuppressionRequest,
  type Suppression,
} from "@/lib/api";
import { useToast } from "@/components/Toast";

type Scope = "service" | "package" | "dst_ip";
const SCOPES: { value: Scope; label: string }[] = [
  { value: "service", label: "Service" },
  { value: "package", label: "Package" },
  { value: "dst_ip", label: "Destination IP" },
];

export default function SuppressionsPage() {
  const qc = useQueryClient();
  const { show } = useToast();

  const { data, isLoading, error } = useQuery<Suppression[]>({
    queryKey: ["suppressions"],
    queryFn: suppressionsApi.list,
  });

  const create = useMutation({
    mutationFn: (body: CreateSuppressionRequest) =>
      suppressionsApi.create(body),
    onMutate: async (body) => {
      await qc.cancelQueries({ queryKey: ["suppressions"] });
      const prev = qc.getQueryData<Suppression[]>(["suppressions"]) ?? [];
      const optimistic: Suppression = {
        id: `optimistic-${Date.now()}`,
        scope: body.scope,
        value: body.value,
        expires_at: body.expires_at ?? null,
        created_at: new Date().toISOString(),
        created_by: "admin",
      };
      qc.setQueryData<Suppression[]>(
        ["suppressions"],
        [optimistic, ...prev],
      );
      return { prev };
    },
    onError: (err: Error, _body, ctx) => {
      if (ctx?.prev) qc.setQueryData(["suppressions"], ctx.prev);
      show({ kind: "error", message: `Create failed: ${err.message}` });
    },
    onSuccess: () => {
      show({ kind: "success", message: "Suppression created" });
      qc.invalidateQueries({ queryKey: ["suppressions"] });
    },
  });

  const del = useMutation({
    mutationFn: (id: string) => suppressionsApi.delete(id),
    onMutate: async (id) => {
      await qc.cancelQueries({ queryKey: ["suppressions"] });
      const prev = qc.getQueryData<Suppression[]>(["suppressions"]) ?? [];
      qc.setQueryData<Suppression[]>(
        ["suppressions"],
        prev.filter((s) => s.id !== id),
      );
      return { prev };
    },
    onError: (err: Error, _id, ctx) => {
      if (ctx?.prev) qc.setQueryData(["suppressions"], ctx.prev);
      show({ kind: "error", message: `Delete failed: ${err.message}` });
    },
    onSuccess: () => {
      show({ kind: "success", message: "Suppression removed" });
      qc.invalidateQueries({ queryKey: ["suppressions"] });
    },
  });

  if (isLoading) {
    return <div className="text-slate-400">Loading suppressions…</div>;
  }
  if (error) {
    return (
      <div role="alert" className="text-rose-400">
        Error: {(error as Error).message}
      </div>
    );
  }

  const rows = data ?? [];

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Suppressions</h1>

      <CreateSuppressionForm
        onSubmit={(body) => create.mutate(body)}
        submitting={create.isPending}
      />

      {rows.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
          No suppressions configured.
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/80 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Scope</th>
                <th className="px-4 py-3 font-medium">Value</th>
                <th className="px-4 py-3 font-medium">Expires</th>
                <th className="px-4 py-3 font-medium">Created</th>
                <th className="px-4 py-3 font-medium">By</th>
                <th className="px-4 py-3 font-medium" />
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {rows.map((s) => (
                <tr key={s.id} className="hover:bg-slate-900/30 transition">
                  <td className="px-4 py-3 text-slate-300">{s.scope}</td>
                  <td className="px-4 py-3 text-slate-200 font-mono text-xs">
                    {s.value}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
                    {s.expires_at
                      ? new Date(s.expires_at).toLocaleString()
                      : "never"}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
                    {new Date(s.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {s.created_by || "—"}
                  </td>
                  <td className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => del.mutate(s.id)}
                      disabled={del.isPending}
                      className="text-xs text-rose-300 hover:text-rose-200 disabled:opacity-50"
                      aria-label={`Delete suppression ${s.scope}=${s.value}`}
                    >
                      Delete
                    </button>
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

function CreateSuppressionForm({
  onSubmit,
  submitting,
}: {
  onSubmit: (body: CreateSuppressionRequest) => void;
  submitting: boolean;
}) {
  const [scope, setScope] = useState<Scope>("package");
  const [value, setValue] = useState("");
  const [expiresAt, setExpiresAt] = useState<string>("");

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!value.trim()) return;
    onSubmit({
      scope,
      value: value.trim(),
      expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
    });
    setValue("");
    setExpiresAt("");
  }

  return (
    <form
      onSubmit={submit}
      className="rounded-xl border border-slate-800 bg-slate-900/50 p-5"
      aria-labelledby="create-supp-title"
    >
      <h2 id="create-supp-title" className="text-sm font-semibold text-slate-300 mb-4">
        Create suppression
      </h2>

      <fieldset className="mb-4">
        <legend className="mb-2 text-xs font-medium text-slate-400">
          Scope
        </legend>
        <div className="flex flex-wrap gap-3">
          {SCOPES.map((s) => (
            <label key={s.value} className="inline-flex items-center gap-2 text-sm text-slate-200">
              <input
                type="radio"
                name="scope"
                value={s.value}
                checked={scope === s.value}
                onChange={() => setScope(s.value)}
                className="accent-emerald-500"
              />
              {s.label}
            </label>
          ))}
        </div>
      </fieldset>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-slate-400">
            Value
          </span>
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            required
            placeholder={
              scope === "service"
                ? "billing"
                : scope === "package"
                  ? "left-pad@1.3.0"
                  : "203.0.113.0/24"
            }
            className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/50 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-slate-400">
            Expires (optional)
          </span>
          <input
            type="datetime-local"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 focus:border-emerald-500/50 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"
          />
        </label>
      </div>

      <div className="mt-4 flex justify-end">
        <button
          type="submit"
          disabled={submitting || !value.trim()}
          className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-sm text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
        >
          {submitting ? "Creating…" : "Create suppression"}
        </button>
      </div>
    </form>
  );
}
