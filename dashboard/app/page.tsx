import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Sentinel — Runtime Security",
};

export default function HomePage() {
  return (
    <div className="space-y-8">
      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8">
        <h1 className="text-3xl font-bold text-emerald-400 mb-2">
          Sentinel Runtime Security
        </h1>
        <p className="text-slate-400 max-w-2xl">
          Detect what your dependencies actually do at runtime — not what a CVE
          database says about them. Python + Node.js support, eBPF-powered,
          self-hosted.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <StatusCard title="Agent Status" value="Healthy" variant="success" />
        <StatusCard title="Active Alerts" value="0" variant="neutral" />
        <StatusCard title="Blocked Events (24h)" value="0" variant="neutral" />
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6">
        <h2 className="text-lg font-semibold mb-4">Quick Links</h2>
        <div className="flex gap-4">
          <Link
            href="/alerts"
            className="px-4 py-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20 transition"
          >
            View Alerts
          </Link>
          <Link
            href="/services"
            className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700 transition"
          >
            Service Catalog
          </Link>
        </div>
      </div>
    </div>
  );
}

function StatusCard({
  title,
  value,
  variant,
}: {
  title: string;
  value: string;
  variant: "success" | "warning" | "danger" | "neutral";
}) {
  const variantClasses = {
    success: "border-emerald-500/20 bg-emerald-500/10 text-emerald-400",
    warning: "border-amber-500/20 bg-amber-500/10 text-amber-400",
    danger: "border-rose-500/20 bg-rose-500/10 text-rose-400",
    neutral: "border-slate-700 bg-slate-800 text-slate-300",
  };

  return (
    <div className={`rounded-xl border p-6 ${variantClasses[variant]}`}>
      <div className="text-sm opacity-80 mb-1">{title}</div>
      <div className="text-2xl font-bold">{value}</div>
    </div>
  );
}
