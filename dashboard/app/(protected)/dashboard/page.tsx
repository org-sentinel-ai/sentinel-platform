import type { Metadata } from "next";
import Link from "next/link";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  ShieldCheck,
  AlertTriangle,
  Ban,
  Boxes,
  BellOff,
  Bell,
  Share2,
  FlaskConical,
} from "lucide-react";

export const metadata: Metadata = {
  title: "Dashboard — Sentinel",
};

function StatCard({
  label,
  value,
  icon: Icon,
  accent,
}: {
  label: string;
  value: string;
  icon: React.ComponentType<{ className?: string }>;
  accent: "emerald" | "neutral";
}) {
  return (
    <Card className="transition hover:border-primary/30">
      <CardHeader className="flex flex-row items-start justify-between pb-2">
        <div>
          <CardDescription className="text-xs font-medium">{label}</CardDescription>
          <CardTitle className="mt-1 text-3xl font-bold">{value}</CardTitle>
        </div>
        <div
          className={`shrink-0 rounded-lg p-2 ${
            accent === "emerald"
              ? "bg-emerald-500/10 text-emerald-400"
              : "bg-muted text-muted-foreground"
          }`}
        >
          <Icon className="h-4 w-4" />
        </div>
      </CardHeader>
    </Card>
  );
}

export default function DashboardPage() {
  return (
    <div className="space-y-6">
      {/* Page header */}
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Runtime supply-chain security overview
        </p>
      </div>

      {/* Stat cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Agent Status"
          value="Healthy"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          label="Active Alerts"
          value="0"
          icon={AlertTriangle}
          accent="neutral"
        />
        <StatCard
          label="Blocked Events (24h)"
          value="0"
          icon={Ban}
          accent="neutral"
        />
        <StatCard
          label="Services Monitored"
          value="0"
          icon={Boxes}
          accent="neutral"
        />
      </div>

      {/* Bottom section */}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Recent Alerts — empty state */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">Recent Alerts</CardTitle>
            <CardDescription>
              Security events detected across your monitored services
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <BellOff className="h-10 w-10 text-muted-foreground/40 mb-3" />
              <p className="text-sm font-medium text-muted-foreground">No alerts yet</p>
              <p className="text-xs text-muted-foreground/60 mt-1">
                Alerts will appear here when runtime threats are detected
              </p>
            </div>
          </CardContent>
        </Card>

        {/* Quick Actions */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Quick Actions</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <Button asChild variant="outline" className="w-full justify-start gap-2">
              <Link href="/alerts">
                <Bell className="h-4 w-4" />
                View alerts
              </Link>
            </Button>
            <Button asChild variant="outline" className="w-full justify-start gap-2">
              <Link href="/services">
                <Boxes className="h-4 w-4" />
                Service catalog
              </Link>
            </Button>
            <Button asChild variant="outline" className="w-full justify-start gap-2">
              <Link href="/graph">
                <Share2 className="h-4 w-4" />
                Blast-radius graph
              </Link>
            </Button>
            <Button asChild variant="outline" className="w-full justify-start gap-2">
              <Link href="/simulator">
                <FlaskConical className="h-4 w-4" />
                What-if simulator
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
