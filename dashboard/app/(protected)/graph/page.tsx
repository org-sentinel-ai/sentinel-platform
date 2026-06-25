"use client";

import { Suspense } from "react";
import dynamic from "next/dynamic";
import { PageHeader } from "@/components/PageHeader";
import { Card } from "@/components/ui/card";

const GraphCanvas = dynamic(() => import("./GraphCanvas"), {
  ssr: false,
  loading: () => (
    <Card className="p-12 text-center text-muted-foreground">
      Loading graph engine…
    </Card>
  ),
});

export default function GraphPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Blast Radius Graph"
        description="Visualize service dependencies and blast radius."
      />
      <Suspense
        fallback={
          <Card className="p-12 text-center text-muted-foreground">
            Loading…
          </Card>
        }
      >
        <GraphCanvas />
      </Suspense>
    </div>
  );
}
