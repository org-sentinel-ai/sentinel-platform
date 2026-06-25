"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { useQuery, useMutation } from "@tanstack/react-query";
import {
  graphApi,
  simulateApi,
  type GraphNode,
  type SimulationResponse,
} from "@/lib/api";
import { SimulationResult } from "./SimulationResult";

const ACTIONS = ["BLOCK", "QUARANTINE", "ISOLATE"] as const;
type Action = (typeof ACTIONS)[number];

export default function SimulatorPage() {
  const router = useRouter();
  const [selectedNodeId, setSelectedNodeId] = useState<string>("");
  const [selectedAction, setSelectedAction] = useState<Action>("BLOCK");

  const servicesQuery = useQuery({
    queryKey: ["graph-services"],
    queryFn: graphApi.services,
    retry: false,
  });

  const simulateMutation = useMutation<SimulationResponse, Error, void>({
    mutationFn: () =>
      simulateApi.create({
        node_id: selectedNodeId,
        action: selectedAction,
      }),
  });

  const nodes: GraphNode[] = servicesQuery.data?.nodes ?? [];
  const selectedNode = nodes.find((n) => n.id === selectedNodeId);

  const canRun = !!selectedNodeId;

  function handleRun() {
    if (!canRun) return;
    simulateMutation.mutate();
  }

  function handleVisualize() {
    if (!selectedNodeId) return;
    router.push(
      `/graph?simulate=${encodeURIComponent(selectedNodeId)}&action=${encodeURIComponent(selectedAction)}`,
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">What-If Simulator</h1>
          <p className="mt-1 text-sm text-slate-500">
            Predict the blast radius of a policy action before applying it.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Controls */}
        <div className="lg:col-span-1 space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-4">
            <div>
              <label
                htmlFor="node-select"
                className="block text-sm font-medium text-slate-300 mb-1.5"
              >
                Target Service
              </label>
              {servicesQuery.isLoading ? (
                <div className="text-sm text-slate-500">Loading services…</div>
              ) : servicesQuery.error ? (
                <div className="text-sm text-rose-400">
                  Error: {(servicesQuery.error as Error).message}
                </div>
              ) : (
                <select
                  id="node-select"
                  value={selectedNodeId}
                  onChange={(e) => setSelectedNodeId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/50"
                >
                  <option value="">Select a service…</option>
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.label ?? n.id}
                    </option>
                  ))}
                </select>
              )}
            </div>

            <div>
              <label
                htmlFor="action-select"
                className="block text-sm font-medium text-slate-300 mb-1.5"
              >
                Policy Action
              </label>
              <select
                id="action-select"
                value={selectedAction}
                onChange={(e) => setSelectedAction(e.target.value as Action)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/50"
              >
                {ACTIONS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={handleRun}
              disabled={!canRun || simulateMutation.isPending}
              className={`w-full rounded-lg px-4 py-2.5 text-sm font-semibold transition ${
                canRun && !simulateMutation.isPending
                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-500/20"
                  : "bg-slate-800 text-slate-500 border border-slate-700 cursor-not-allowed"
              }`}
            >
              {simulateMutation.isPending ? "Running…" : "Run Simulation"}
            </button>

            {selectedNodeId && (
              <button
                type="button"
                onClick={handleVisualize}
                className="w-full rounded-lg px-4 py-2.5 text-sm font-semibold transition bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700"
              >
                Visualize on Graph
              </button>
            )}
          </div>

          {selectedNode && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-sm space-y-1">
              <div className="text-slate-400">
                Node: <span className="text-slate-100">{selectedNode.label ?? selectedNode.id}</span>
              </div>
              <div className="text-slate-400">
                Status: <span className="text-slate-100">{selectedNode.status}</span>
              </div>
              {selectedNode.namespace && (
                <div className="text-slate-400">
                  Namespace: <span className="text-slate-100">{selectedNode.namespace}</span>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Results */}
        <div className="lg:col-span-2">
          {simulateMutation.isPending ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
              Running simulation…
            </div>
          ) : simulateMutation.error ? (
            <div className="rounded-xl border border-rose-500/20 bg-rose-500/10 p-6 text-rose-400 text-sm">
              Simulation failed: {(simulateMutation.error as Error).message}
            </div>
          ) : simulateMutation.data ? (
            <SimulationResult result={simulateMutation.data} />
          ) : (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-500">
              Choose a service and action, then run the simulation to see predicted impact.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
