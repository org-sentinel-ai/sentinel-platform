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
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { PageHeader } from "@/components/PageHeader";
import { Ban } from "lucide-react";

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
    return (
      <div className="space-y-6">
        <PageHeader title="Suppressions" />
        <Card className="p-12 text-center text-muted-foreground">Loading suppressions…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Suppressions" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }

  const rows = data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader title="Suppressions" />

      <CreateSuppressionForm
        onSubmit={(body) => create.mutate(body)}
        submitting={create.isPending}
      />

      {rows.length === 0 ? (
        <Card className="p-12 text-center text-muted-foreground flex flex-col items-center gap-2">
          <Ban className="h-8 w-8" />
          <span>No suppressions configured.</span>
        </Card>
      ) : (
        <div className="rounded-xl border border-border overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Scope</TableHead>
                <TableHead>Value</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>By</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => (
                <TableRow key={s.id}>
                  <TableCell className="text-foreground">{s.scope}</TableCell>
                  <TableCell className="text-foreground font-mono text-xs">
                    {s.value}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {s.expires_at
                      ? new Date(s.expires_at).toLocaleString()
                      : "never"}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {new Date(s.created_at).toLocaleString()}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {s.created_by || "—"}
                  </TableCell>
                  <TableCell>
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() => del.mutate(s.id)}
                      disabled={del.isPending}
                      aria-label={`Delete suppression ${s.scope}=${s.value}`}
                    >
                      Delete
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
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
    <Card>
      <form
        onSubmit={submit}
        aria-labelledby="create-supp-title"
      >
        <CardHeader>
          <CardTitle id="create-supp-title">Create suppression</CardTitle>
        </CardHeader>
        <CardContent>
          <fieldset className="mb-4">
            <legend className="mb-2 text-xs font-medium text-muted-foreground">
              Scope
            </legend>
            <div className="flex flex-wrap gap-3">
              {SCOPES.map((s) => (
                <label key={s.value} className="inline-flex items-center gap-2 text-sm text-foreground">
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
              <span className="mb-1 block text-xs font-medium text-muted-foreground">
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
                className="w-full rounded border border-border bg-background px-2 py-1.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary/50 focus:outline-none focus:ring-1 focus:ring-primary/40"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-muted-foreground">
                Expires (optional)
              </span>
              <input
                type="datetime-local"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
                className="w-full rounded border border-border bg-background px-2 py-1.5 text-sm text-foreground focus:border-primary/50 focus:outline-none focus:ring-1 focus:ring-primary/40"
              />
            </label>
          </div>

          <div className="mt-4 flex justify-end">
            <Button type="submit" disabled={submitting || !value.trim()}>
              {submitting ? "Creating…" : "Create suppression"}
            </Button>
          </div>
        </CardContent>
      </form>
    </Card>
  );
}
