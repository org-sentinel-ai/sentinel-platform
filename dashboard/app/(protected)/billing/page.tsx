"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { billingApi } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle, CardDescription, CardContent, CardFooter } from "@/components/ui/card";
import { PageHeader } from "@/components/PageHeader";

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
      <PageHeader
        title="Billing"
        description="Manage your Sentinel plan, view usage, and upgrade or downgrade at any time."
      />

      {error && (
        <Card className="border-destructive/50">
          <CardContent className="pt-6 text-destructive">
            {error}
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {PLANS.map((plan) => (
          <Card key={plan.id} className="flex flex-col">
            <CardHeader>
              <CardTitle>{plan.name}</CardTitle>
              <CardDescription>{plan.description}</CardDescription>
              <div className="mt-2 text-2xl font-bold text-primary">
                {plan.price}
              </div>
            </CardHeader>
            <CardContent className="flex-1">
              <ul className="space-y-2">
                {plan.features.map((f) => (
                  <li key={f} className="flex items-center gap-2 text-sm text-foreground">
                    <span className="text-primary">✓</span> {f}
                  </li>
                ))}
              </ul>
            </CardContent>
            <CardFooter>
              <Button
                onClick={() => handleSubscribe(plan.id)}
                disabled={loading === plan.id}
                className="w-full"
              >
                {loading === plan.id ? "Loading…" : plan.cta}
              </Button>
            </CardFooter>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Current Usage</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <UsageCard title="Events Ingested" value="1.2M" period="this month" />
            <UsageCard title="Agents Active" value="4" period="across 2 clusters" />
            <UsageCard title="Alerts Fired" value="12" period="this month" />
          </div>
        </CardContent>
      </Card>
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
    <div className="rounded-lg border border-border bg-muted/50 p-4">
      <div className="text-sm text-muted-foreground">{title}</div>
      <div className="text-2xl font-bold text-foreground mt-1">{value}</div>
      <div className="text-xs text-muted-foreground mt-1">{period}</div>
    </div>
  );
}
