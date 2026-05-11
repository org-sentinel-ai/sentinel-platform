"use client";

import type { SafePinPatch } from "@/lib/api";

interface SafePinCardProps {
  patch: SafePinPatch;
  fallbackCiStatus?: string | null;
}

export function SafePinCard({ patch, fallbackCiStatus }: SafePinCardProps) {
  const ci = patch.ci_status ?? fallbackCiStatus ?? "unknown";

  return (
    <section
      aria-labelledby="safepin-title"
      className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-5"
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3
            id="safepin-title"
            className="text-sm font-semibold text-emerald-300 uppercase tracking-wider"
          >
            Safe-Pin PR
          </h3>
          <a
            href={patch.pr_url}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-1 inline-block text-sm font-medium text-slate-100 hover:underline"
          >
            {patch.title || patch.pr_url}
          </a>
          <div className="mt-2 flex gap-3 text-xs">
            <PrStatusPill status={patch.status} />
            <CiStatusPill status={ci} />
            {patch.head_branch ? (
              <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-300">
                {patch.head_branch}
                {patch.base_branch ? ` → ${patch.base_branch}` : ""}
              </span>
            ) : null}
          </div>
        </div>
        <a
          href={patch.pr_url}
          target="_blank"
          rel="noopener noreferrer"
          className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
        >
          Open PR
        </a>
      </div>
      {patch.files_changed && patch.files_changed.length > 0 ? (
        <div className="mt-3">
          <div className="mb-1 text-xs font-medium text-slate-400">
            Files changed
          </div>
          <ul className="space-y-0.5 text-xs text-slate-300" role="list">
            {patch.files_changed.map((f) => (
              <li key={f} className="font-mono">
                {f}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

function PrStatusPill({ status }: { status: string }) {
  const cls = (() => {
    switch (status) {
      case "merged":
        return "border-violet-500/30 bg-violet-500/10 text-violet-300";
      case "open":
        return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
      case "closed":
        return "border-rose-500/30 bg-rose-500/10 text-rose-300";
      default:
        return "border-slate-700 bg-slate-800 text-slate-300";
    }
  })();
  return (
    <span
      className={`rounded border px-2 py-0.5 font-medium ${cls}`}
      aria-label={`PR status ${status}`}
    >
      PR: {status}
    </span>
  );
}

function CiStatusPill({ status }: { status: string }) {
  const cls = (() => {
    switch (status) {
      case "success":
        return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
      case "failure":
        return "border-rose-500/30 bg-rose-500/10 text-rose-300";
      case "pending":
        return "border-amber-500/30 bg-amber-500/10 text-amber-300";
      default:
        return "border-slate-700 bg-slate-800 text-slate-300";
    }
  })();
  return (
    <span
      className={`rounded border px-2 py-0.5 font-medium ${cls}`}
      aria-label={`CI status ${status}`}
    >
      CI: {status}
    </span>
  );
}
