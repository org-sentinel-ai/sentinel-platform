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
import { Card, CardHeader, CardTitle, CardContent, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/PageHeader";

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
      <PageHeader
        title="What-If Simulator"
        description="Predict the blast radius of a policy action before applying it."
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1 space-y-4">
          <Card className="space-y-4">
            <CardContent className="pt-6 space-y-4">
              <div>
                <label
                  htmlFor="node-select"
                  className="block text-sm font-medium text-foreground mb-1.5"
                >
                  Target Service
                </label>
                {servicesQuery.isLoading ? (
                  <div className="text-sm text-muted-foreground">Loading services…</div>
                ) : servicesQuery.error ? (
                  <div className="text-sm text-destructive">
                    Error: {(servicesQuery.error as Error).message}
                  </div>
                ) : (
                  <select
                    id="node-select"
                    value={selectedNodeId}
                    onChange={(e) => setSelectedNodeId(e.target.value)}
                    className="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary/50"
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
                  className="block text-sm font-medium text-foreground mb-1.5"
                >
                  Policy Action
                </label>
                <select
                  id="action-select"
                  value={selectedAction}
                  onChange={(e) => setSelectedAction(e.target.value as Action)}
                  className="w-full rounded-lg border border-border bg-background px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary/50"
                >
                  {ACTIONS.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </div>

              <Button
                onClick={handleRun}
                disabled={!canRun || simulateMutation.isPending}
                className="w-full"
              >
                {simulateMutation.isPending ? "Running…" : "Run Simulation"}
              </Button>

              {selectedNodeId && (
                <Button
                  variant="outline"
                  onClick={handleVisualize}
                  className="w-full"
                >
                  Visualize on Graph
                </Button>
              )}
            </CardContent>
          </Card>

          {selectedNode && (
            <Card>
              <CardContent className="pt-6 space-y-1 text-sm">
                <div className="text-muted-foreground">
                  Node: <span className="text-foreground">{selectedNode.label ?? selectedNode.id}</span>
                </div>
                <div className="text-muted-foreground">
                  Status: <span className="text-foreground">{selectedNode.status}</span>
                </div>
                {selectedNode.namespace && (
                  <div className="text-muted-foreground">
                    Namespace: <span className="text-foreground">{selectedNode.namespace}</span>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </div>

        <div className="lg:col-span-2">
          {simulateMutation.isPending ? (
            <Card className="p-12 text-center text-muted-foreground">
              Running simulation…
            </Card>
          ) : simulateMutation.error ? (
            <Card className="border-destructive/50 text-destructive">
              <CardContent className="pt-6">
                Simulation failed: {(simulateMutation.error as Error).message}
              </CardContent>
            </Card>
          ) : simulateMutation.data ? (
            <SimulationResult result={simulateMutation.data} />
          ) : (
            <Card className="p-12 text-center text-muted-foreground">
              Choose a service and action, then run the simulation to see predicted impact.
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
