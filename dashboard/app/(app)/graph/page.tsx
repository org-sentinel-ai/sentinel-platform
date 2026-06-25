"use client";

import { Suspense } from "react";
import dynamic from "next/dynamic";

// PixiJS pulls in WebGL bindings; render only on the client.
const GraphCanvas = dynamic(() => import("./GraphCanvas"), {
  ssr: false,
  loading: () => (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
      Loading graph engine…
    </div>
  ),
});

export default function GraphPage() {
  return (
    <Suspense
      fallback={
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
          Loading…
        </div>
      }
    >
      <GraphCanvas />
    </Suspense>
  );
}
