"use client";

import { useEffect, useId, useState } from "react";
import { Modal } from "./Modal";
import { policiesApi, ipToCidr24, type CreatePolicyRequest } from "@/lib/api";
import { useToast } from "./Toast";
import { useMutation, useQueryClient } from "@tanstack/react-query";

interface BlockPolicyModalProps {
  open: boolean;
  onClose: () => void;
  alert: {
    alert_id: string;
    service_name: string | null;
    package_name: string | null;
    dst_ip?: string | null;
    dst_cidr?: string | null;
    dst_port?: number | null;
  };
}

/**
 * Modal that pre-fills a "block" policy from an alert and posts it to
 * /api/v1/policies. Pessimistic submit (we wait for the server) so we can
 * surface validation errors. Optimistic invalidation refreshes the policies
 * list immediately after success.
 */
export function BlockPolicyModal({ open, onClose, alert }: BlockPolicyModalProps) {
  const { show } = useToast();
  const qc = useQueryClient();
  const descId = useId();

  const defaultCidr =
    alert.dst_cidr ?? ipToCidr24(alert.dst_ip ?? null) ?? "";
  const defaultName = buildDefaultName(alert);

  const [name, setName] = useState(defaultName);
  const [service, setService] = useState(alert.service_name ?? "");
  const [pkg, setPkg] = useState(alert.package_name ?? "");
  const [cidr, setCidr] = useState(defaultCidr);
  const [port, setPort] = useState<string>(
    alert.dst_port != null ? String(alert.dst_port) : "",
  );

  // Re-sync defaults if the modal is re-opened with a different alert.
  useEffect(() => {
    if (!open) return;
    setName(buildDefaultName(alert));
    setService(alert.service_name ?? "");
    setPkg(alert.package_name ?? "");
    setCidr(alert.dst_cidr ?? ipToCidr24(alert.dst_ip ?? null) ?? "");
    setPort(alert.dst_port != null ? String(alert.dst_port) : "");
  }, [open, alert]);

  const create = useMutation({
    mutationFn: (body: CreatePolicyRequest) => policiesApi.create(body),
    onSuccess: (policy) => {
      qc.invalidateQueries({ queryKey: ["policies"] });
      show({
        kind: "success",
        message: `Block policy "${policy.name}" created`,
        href: `/policies/${encodeURIComponent(policy.name)}`,
        hrefLabel: "View policy",
      });
      onClose();
    },
    onError: (err: Error) => {
      show({ kind: "error", message: `Failed to create policy: ${err.message}` });
    },
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const portNum = port.trim() === "" ? null : Number(port);
    if (portNum !== null && (Number.isNaN(portNum) || portNum < 0 || portNum > 65535)) {
      show({ kind: "error", message: "Port must be 0–65535." });
      return;
    }
    const body: CreatePolicyRequest = {
      name: name.trim(),
      action: "block",
      match: {
        service: service.trim() || null,
        package: pkg.trim() || null,
        dst_cidr: cidr.trim() || null,
        dst_port: portNum,
      },
    };
    create.mutate(body);
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Block this in the future"
      describedBy={descId}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-700"
          >
            Cancel
          </button>
          <button
            type="submit"
            form="block-form"
            disabled={create.isPending}
            className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-sm text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
          >
            {create.isPending ? "Creating…" : "Create block policy"}
          </button>
        </>
      }
    >
      <p id={descId} className="text-xs text-slate-400 mb-4">
        Creates a <code>SentinelPolicy</code> with <code>action: block</code> matching the fields below.
        Leave a field blank to ignore it in the match.
      </p>
      <form id="block-form" onSubmit={submit} className="space-y-3">
        <Field label="Policy name" htmlForId="bp-name" required>
          <input
            id="bp-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            className={inputCls}
          />
        </Field>
        <Field label="Service" htmlForId="bp-service">
          <input
            id="bp-service"
            value={service}
            onChange={(e) => setService(e.target.value)}
            className={inputCls}
          />
        </Field>
        <Field label="Package" htmlForId="bp-pkg">
          <input
            id="bp-pkg"
            value={pkg}
            onChange={(e) => setPkg(e.target.value)}
            className={inputCls}
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Destination CIDR" htmlForId="bp-cidr">
            <input
              id="bp-cidr"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              placeholder="e.g. 169.254.169.0/24"
              className={inputCls}
            />
          </Field>
          <Field label="Destination port" htmlForId="bp-port">
            <input
              id="bp-port"
              value={port}
              onChange={(e) => setPort(e.target.value)}
              inputMode="numeric"
              className={inputCls}
            />
          </Field>
        </div>
        {create.error ? (
          <div role="alert" className="text-xs text-rose-400">
            {(create.error as Error).message}
          </div>
        ) : null}
      </form>
    </Modal>
  );
}

const inputCls =
  "w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/50 focus:outline-none focus:ring-1 focus:ring-emerald-500/40";

function Field({
  label,
  htmlForId,
  required,
  children,
}: {
  label: string;
  htmlForId: string;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <label htmlFor={htmlForId} className="block">
      <span className="mb-1 block text-xs font-medium text-slate-400">
        {label}
        {required ? <span className="text-rose-400"> *</span> : null}
      </span>
      {children}
    </label>
  );
}

function buildDefaultName(alert: {
  alert_id: string;
  service_name: string | null;
  package_name: string | null;
}): string {
  const seg = [
    "block",
    alert.service_name ?? "svc",
    alert.package_name ?? "any",
  ]
    .map((s) => s.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-|-$/g, ""))
    .filter(Boolean)
    .join("-");
  const suffix = (alert.alert_id || "").slice(0, 6);
  return suffix ? `${seg}-${suffix}` : seg;
}
