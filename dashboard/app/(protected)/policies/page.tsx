"use client";

import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { policiesApi, type Policy } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";
import { ShieldOff } from "lucide-react";

export default function PoliciesPage() {
  const { data: policies, isLoading, error } = useQuery({
    queryKey: ["policies"],
    queryFn: policiesApi.list,
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Policies" />
        <Card className="p-12 text-center text-muted-foreground">Loading policies…</Card>
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Policies" />
        <Card className="p-6 border-destructive/50 text-destructive">
          Error: {(error as Error).message}
        </Card>
      </div>
    );
  }

  const rows = policies ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Policies"
        description={`${rows.length} total`}
      />

      {rows.length === 0 ? (
        <Card className="p-12 text-center text-muted-foreground flex flex-col items-center gap-2">
          <ShieldOff className="h-8 w-8" />
          <span>
            No policies yet. Open any alert and click{" "}
            <span className="text-destructive">Block this in the future</span> to
            create your first one.
          </span>
        </Card>
      ) : (
        <div className="rounded-xl border border-border overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Match</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Created by</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((p) => (
                <TableRow key={p.name}>
                  <TableCell className="text-foreground">
                    <Link
                      href={`/policies/${encodeURIComponent(p.name)}`}
                      className="hover:text-primary"
                    >
                      {p.name}
                    </Link>
                  </TableCell>
                  <TableCell className="text-muted-foreground font-mono text-xs">
                    {summarizeMatch(p)}
                  </TableCell>
                  <TableCell>
                    <ActionBadge action={p.action} />
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {p.created_by || "—"}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {p.created_at
                      ? new Date(p.created_at).toLocaleString()
                      : "—"}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {p.expires_at
                      ? new Date(p.expires_at).toLocaleString()
                      : "—"}
                  </TableCell>
                  <TableCell>
                    <PolicyStatusBadge policy={p} />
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
  const variant = action === "block" ? "destructive" : action === "alert" ? "default" : "secondary";
  return <Badge variant={variant}>{action}</Badge>;
}

function PolicyStatusBadge({ policy }: { policy: Policy }) {
  const status = computeStatus(policy);
  return (
    <Badge variant={status === "active" ? "default" : "secondary"}>
      {status}
    </Badge>
  );
}

function computeStatus(p: Policy): "active" | "expired" {
  if (p.status === "expired") return "expired";
  if (p.expires_at && new Date(p.expires_at).getTime() < Date.now()) {
    return "expired";
  }
  return "active";
}
