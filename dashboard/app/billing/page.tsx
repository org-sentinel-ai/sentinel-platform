"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { billingApi } from "@/lib/api";

interface Plan {
  id: string;
  name: string;
  price: string;
  description: string;
  features: string[];
  cta: string;
}

const PLANS: Plan[] = [
  {
    id: "edge",
    name: "Sentinel Edge",
    price: "$1,500 / mo",
    description: "Single-cluster protection with real-time alerting.",
    features: [
      "1 Kubernetes cluster",
      "Real-time eBPF telemetry",
      "Slack + webhook alerts",
      "Community support",
    ],
    cta: "Subscribe",
  },
  {
    id: "platform",
    name: "Sentinel Platform",
    price: "$8 / core / mo",
    description: "Multi-cluster with advanced analytics and drift detection.",
    features: [
      "Unlimited clusters",
      "Capability-drift detection",
      "OTLP ingest + graph analytics",
      "Priority email support",
    ],
    cta: "Subscribe",
  },
  {
    id: "sovereign",
    name: "Sentinel Sovereign",
    price: "Custom",
    description: "Air-gapped deployment with on-premise inference.",
    features: [
      "Fully air-gapped",
      "COSign-signed model updates",
      "Custom SLA + onboarding",
      "Dedicated support channel",
    ],
    cta: "Contact Sales",
  },
];

export default function BillingPage() {
  const router = useRouter();
  const [loading, setLoading] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleSubscribe(planId: string) {
    if (planId === "sovereign") {
      window.location.href = "mailto:sales@sentinel-ai.dev";
      return;
    }
    setLoading(planId);
    setError(null);
    try {
      // In a real integration this would redirect to Stripe Checkout.
      // For now we call the local billing endpoint to create a subscription stub.
      const res = await billingApi.subscribe({
        tenant_id: "tenant_demo",
        email: "admin@example.com",
        plan: planId,
      });
      // eslint-disable-next-line no-console
      console.log("subscription created", res);
      router.refresh();
    } catch (e: any) {
      setError(e?.message ?? "Subscription failed");
    } finally {
      setLoading(null);
    }
  }

  return (
    <div className="space-y-8">
      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8">
        <h1 className="text-3xl font-bold text-emerald-400 mb-2">Billing</h1>
        <p className="text-slate-400 max-w-2xl">
          Manage your Sentinel plan, view usage, and upgrade or downgrade at any time.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/20 bg-rose-500/10 p-4 text-rose-400">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {PLANS.map((plan) => (
          <div
            key={plan.id}
            className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col"
          >
            <h2 className="text-xl font-semibold text-slate-100">{plan.name}</h2>
            <div className="mt-2 text-2xl font-bold text-emerald-400">{plan.price}</div>
            <p className="mt-2 text-sm text-slate-400">{plan.description}</p>
            <ul className="mt-4 space-y-2 flex-1">
              {plan.features.map((f) => (
                <li key={f} className="flex items-center gap-2 text-sm text-slate-300">
                  <span className="text-emerald-400">✓</span> {f}
                </li>
              ))}
            </ul>
            <button
              onClick={() => handleSubscribe(plan.id)}
              disabled={loading === plan.id}
              className="mt-6 w-full px-4 py-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20 transition disabled:opacity-50"
            >
              {loading === plan.id ? "Loading…" : plan.cta}
            </button>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6">
        <h2 className="text-lg font-semibold mb-4">Current Usage</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <UsageCard title="Events Ingested" value="1.2M" period="this month" />
          <UsageCard title="Agents Active" value="4" period="across 2 clusters" />
          <UsageCard title="Alerts Fired" value="12" period="this month" />
        </div>
      </div>
    </div>
  );
}

function UsageCard({
  title,
  value,
  period,
}: {
  title: string;
  value: string;
  period: string;
}) {
  return (
    <div className="rounded-lg border border-slate-700 bg-slate-800 p-4">
      <div className="text-sm text-slate-400">{title}</div>
      <div className="text-2xl font-bold text-slate-100 mt-1">{value}</div>
      <div className="text-xs text-slate-500 mt-1">{period}</div>
    </div>
  );
}
