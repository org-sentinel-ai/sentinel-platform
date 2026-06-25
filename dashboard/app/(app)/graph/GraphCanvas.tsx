"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Application,
  Container,
  FederatedPointerEvent,
  Graphics,
  Sprite,
  Text,
  Texture,
} from "pixi.js";
import { useQuery } from "@tanstack/react-query";
import {
  graphApi,
  type GraphEdge,
  type GraphEdgeKind,
  type GraphNode,
  type GraphNodeStatus,
  type GraphPayload,
} from "@/lib/api";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const NODE_COLORS: Record<GraphNodeStatus, number> = {
  "runtime-reachable": 0xef4444, // rose-500 (red)
  "static-only": 0xf59e0b, // amber-500
  "data-sink": 0x3b82f6, // blue-500
  safe: 0x10b981, // emerald-500
};

const EDGE_COLORS: Record<GraphEdgeKind, number> = {
  "static-dep": 0x475569, // slate-600
  "runtime-call": 0xf59e0b, // amber-500
  "data-sink": 0x3b82f6, // blue-500
};

const ALL_EDGE_KINDS: GraphEdgeKind[] = [
  "static-dep",
  "runtime-call",
  "data-sink",
];

const LABEL_LOD_THRESHOLD = 0.4; // hide labels below 0.4x zoom

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export default function GraphCanvas() {
  const searchParams = useSearchParams();
  const seedParam = searchParams?.get("seed");
  const seedSize = seedParam ? Number(seedParam) : 0;

  const containerRef = useRef<HTMLDivElement | null>(null);
  const appRef = useRef<Application | null>(null);
  const cleanupRef = useRef<(() => void) | null>(null);

  const [visibleKinds, setVisibleKinds] = useState<Set<GraphEdgeKind>>(
    new Set(ALL_EDGE_KINDS),
  );
  const [blastFrom, setBlastFrom] = useState<string | null>(null);
  const [zoomLabel, setZoomLabel] = useState(1);
  const [fps, setFps] = useState(0);
  const [layoutEngine, setLayoutEngine] = useState<"webgpu" | "d3" | null>(null);

  // Fetch graph from backend, OR synthesize one when seed is requested.
  const remoteQuery = useQuery<GraphPayload>({
    queryKey: ["graph-services"],
    queryFn: graphApi.services,
    enabled: !seedSize || Number.isNaN(seedSize),
    retry: false,
  });

  const graph: GraphPayload | null = useMemo(() => {
    if (seedSize && !Number.isNaN(seedSize) && seedSize > 0) {
      return synthesizeGraph(seedSize);
    }
    return remoteQuery.data ?? null;
  }, [seedSize, remoteQuery.data]);

  const blastQuery = useQuery({
    queryKey: ["blast-radius", blastFrom],
    queryFn: () => graphApi.blastRadius(blastFrom!),
    enabled: !!blastFrom && !seedSize, // synthetic mode: derive locally
    retry: false,
  });

  // Synthetic blast set: BFS from the node when in seed mode.
  const blastSet = useMemo<Set<string> | null>(() => {
    if (!blastFrom || !graph) return null;
    if (seedSize) {
      return bfsReachable(graph, blastFrom);
    }
    if (blastQuery.data?.reachable_node_ids) {
      return new Set(blastQuery.data.reachable_node_ids);
    }
    return null;
  }, [blastFrom, graph, seedSize, blastQuery.data]);

  // ---- Pixi setup ----
  useEffect(() => {
    let cancelled = false;
    const host = containerRef.current;
    if (!host || !graph) return;

    const app = new Application();
    appRef.current = app;

    const currentGraph = graph;

    (async () => {
      await app.init({
        background: 0x020617, // slate-950
        antialias: true,
        resolution: window.devicePixelRatio || 1,
        autoDensity: true,
        resizeTo: host,
      });
      if (cancelled) {
        app.destroy(true, { children: true, texture: true });
        return;
      }
      host.appendChild(app.canvas);

      const stage = app.stage;
      const world = new Container();
      const edgeLayer = new Graphics();
      const nodeLayer = new Container();
      const labelLayer = new Container();
      const overlayLayer = new Graphics();
      world.addChild(edgeLayer);
      world.addChild(overlayLayer);
      world.addChild(nodeLayer);
      world.addChild(labelLayer);
      stage.addChild(world);

      const { width, height } = host.getBoundingClientRect();
      world.position.set(width / 2, height / 2);

      stage.eventMode = "static";
      stage.hitArea = app.screen;

      // ---- Node sprites with a shared circle texture ----
      const circleTexture = makeCircleTexture(app, 32, 0xffffff);

      const nodesById = new Map<string, GraphNode>();
      const nodeSprites: Sprite[] = [];
      const labels: Text[] = [];

      currentGraph.nodes.forEach((n, i) => {
        nodesById.set(n.id, n);
        const s = new Sprite(circleTexture);
        s.anchor.set(0.5);
        s.tint = NODE_COLORS[n.status] ?? 0x94a3b8;
        s.width = 14;
        s.height = 14;
        s.eventMode = "static";
        s.cursor = "pointer";
        s.on("rightdown", (e: FederatedPointerEvent) => {
          e.stopPropagation();
          setBlastFrom(n.id);
        });
        s.on("pointerdown", (e: FederatedPointerEvent) => {
          // Left-click clears; right-click sets.
          if (e.button === 0) {
            // no-op, but cancel blast on left-click of a different node
          }
        });
        nodeLayer.addChild(s);
        nodeSprites.push(s);

        const lbl = new Text({
          text: n.label,
          style: {
            fontFamily: "ui-sans-serif, system-ui, sans-serif",
            fontSize: 10,
            fill: 0xcbd5e1, // slate-300
          },
        });
        lbl.anchor.set(0.5, -0.6);
        labelLayer.addChild(lbl);
        labels.push(lbl);
      });

      // ---- Initialize positions on a spiral so we have something to render
      const positions = new Float32Array(currentGraph.nodes.length * 2);
      currentGraph.nodes.forEach((_, i) => {
        positions[i * 2] = Math.cos(i * 0.5) * Math.sqrt(i) * 12;
        positions[i * 2 + 1] = Math.sin(i * 0.5) * Math.sqrt(i) * 12;
      });

      // Pulsing animation phase for blast overlay.
      let pulse = 0;

      // ---- Layout worker ----
      let activeWorker: Worker | null = null;

      function attachWorkerHandlers(w: Worker) {
        w.onmessage = (e: MessageEvent) => {
          const m = e.data as { type: string; positions: Float32Array };
          if (m.type === "tick" && m.positions) {
            positions.set(m.positions);
          } else if (m.type === "fallback") {
            w.terminate();
            if (!graph) return;
            const d3w = new Worker(
              new URL("../../../workers/layout.worker.ts", import.meta.url),
              { type: "module" },
            );
            activeWorker = d3w;
            setLayoutEngine("d3");
            attachWorkerHandlers(d3w);
            d3w.postMessage({
              type: "init",
              nodes: currentGraph.nodes.map((n) => ({ id: n.id })),
              links: currentGraph.edges.map((e) => ({
                source: e.source,
                target: e.target,
              })),
            });
          }
        };
      }

      try {
        const wgpu = new Worker(
          new URL("../../../workers/webgpu-layout.worker.ts", import.meta.url),
          { type: "module" },
        );
        activeWorker = wgpu;
        setLayoutEngine("webgpu");
        attachWorkerHandlers(wgpu);
        wgpu.postMessage({
          type: "init",
          nodes: currentGraph.nodes.map((n) => ({ id: n.id })),
          links: currentGraph.edges.map((e) => ({
            source: e.source,
            target: e.target,
          })),
        });
      } catch {
        try {
          const d3w = new Worker(
            new URL("../../../workers/layout.worker.ts", import.meta.url),
            { type: "module" },
          );
          activeWorker = d3w;
          setLayoutEngine("d3");
          attachWorkerHandlers(d3w);
          d3w.postMessage({
            type: "init",
            nodes: currentGraph.nodes.map((n) => ({ id: n.id })),
            links: currentGraph.edges.map((e) => ({
              source: e.source,
              target: e.target,
            })),
          });
        } catch {
          activeWorker = null;
        }
      }

      // ---- Pan / zoom (custom; @pixi/events is bundled into pixi v8) ----
      let dragging = false;
      let dragStart = { x: 0, y: 0 };
      let worldStart = { x: 0, y: 0 };

      stage.on("pointerdown", (e: FederatedPointerEvent) => {
        if (e.button !== 0) return; // only left-drag pans
        // Don't start a pan if we hit a node.
        if (e.target && e.target !== stage) return;
        dragging = true;
        dragStart = { x: e.globalX, y: e.globalY };
        worldStart = { x: world.position.x, y: world.position.y };
      });
      stage.on("pointermove", (e: FederatedPointerEvent) => {
        if (!dragging) return;
        world.position.set(
          worldStart.x + (e.globalX - dragStart.x),
          worldStart.y + (e.globalY - dragStart.y),
        );
      });
      const endDrag = () => {
        dragging = false;
      };
      stage.on("pointerup", endDrag);
      stage.on("pointerupoutside", endDrag);

      const wheelHandler = (ev: WheelEvent) => {
        ev.preventDefault();
        const rect = host.getBoundingClientRect();
        const px = ev.clientX - rect.left;
        const py = ev.clientY - rect.top;
        const factor = ev.deltaY > 0 ? 1 / 1.1 : 1.1;
        const oldScale = world.scale.x;
        const newScale = Math.max(0.1, Math.min(8, oldScale * factor));
        const dx = (px - world.position.x) / oldScale;
        const dy = (py - world.position.y) / oldScale;
        world.scale.set(newScale);
        world.position.set(px - dx * newScale, py - dy * newScale);
        setZoomLabel(newScale);
      };
      host.addEventListener("wheel", wheelHandler, { passive: false });

      // Disable native context menu so right-click works for blast.
      const ctxHandler = (ev: MouseEvent) => ev.preventDefault();
      host.addEventListener("contextmenu", ctxHandler);

      // ---- Render loop ----
      let frameCount = 0;
      let lastFpsTime = performance.now();

      const tickerCb = () => {
        // Place sprites + labels.
        for (let i = 0; i < nodeSprites.length; i++) {
          const x = positions[i * 2];
          const y = positions[i * 2 + 1];
          nodeSprites[i].position.set(x, y);
          labels[i].position.set(x, y);
        }

        // LOD: hide labels below threshold zoom.
        const showLabels = world.scale.x >= LABEL_LOD_THRESHOLD;
        if (labelLayer.visible !== showLabels) {
          labelLayer.visible = showLabels;
        }

        // Draw edges.
        edgeLayer.clear();
        const edges = currentGraph.edges;
        for (let i = 0; i < edges.length; i++) {
          const e = edges[i];
          if (!visibleKinds.has(e.kind)) continue;
          const si = currentGraph.nodes.findIndex((n) => n.id === e.source);
          const ti = currentGraph.nodes.findIndex((n) => n.id === e.target);
          if (si < 0 || ti < 0) continue;
          edgeLayer
            .moveTo(positions[si * 2], positions[si * 2 + 1])
            .lineTo(positions[ti * 2], positions[ti * 2 + 1])
            .stroke({
              color: EDGE_COLORS[e.kind],
              width: 1,
              alpha: 0.45,
            });
        }

        // Blast overlay.
        overlayLayer.clear();
        if (blastSet && blastSet.size > 0) {
          pulse += 0.06;
          const ringAlpha = 0.35 + Math.sin(pulse) * 0.25;
          // Highlight reachable edges first.
          for (let i = 0; i < edges.length; i++) {
            const e = edges[i];
            if (!visibleKinds.has(e.kind)) continue;
            if (!blastSet.has(e.source) || !blastSet.has(e.target)) continue;
            const si = currentGraph.nodes.findIndex((n) => n.id === e.source);
            const ti = currentGraph.nodes.findIndex((n) => n.id === e.target);
            if (si < 0 || ti < 0) continue;
            overlayLayer
              .moveTo(positions[si * 2], positions[si * 2 + 1])
              .lineTo(positions[ti * 2], positions[ti * 2 + 1])
              .stroke({ color: 0xef4444, width: 2, alpha: ringAlpha + 0.2 });
          }
          // Then a pulsing ring around each reachable node.
          for (let i = 0; i < nodeSprites.length; i++) {
            const id = currentGraph.nodes[i].id;
            if (!blastSet.has(id)) continue;
            overlayLayer
              .circle(positions[i * 2], positions[i * 2 + 1], 11 + Math.sin(pulse) * 3)
              .stroke({ color: 0xef4444, width: 2, alpha: ringAlpha });
          }
        }

        // FPS counter (smoothed).
        frameCount++;
        const now = performance.now();
        if (now - lastFpsTime > 500) {
          const f = Math.round((frameCount * 1000) / (now - lastFpsTime));
          setFps(f);
          frameCount = 0;
          lastFpsTime = now;
        }
      };
      app.ticker.add(tickerCb);

      cleanupRef.current = () => {
        host.removeEventListener("wheel", wheelHandler);
        host.removeEventListener("contextmenu", ctxHandler);
        activeWorker?.postMessage({ type: "stop" });
        activeWorker?.terminate();
        app.ticker.remove(tickerCb);
        app.destroy(true, { children: true, texture: true });
        if (app.canvas.parentNode === host) {
          host.removeChild(app.canvas);
        }
      };
    })();

    return () => {
      cancelled = true;
      cleanupRef.current?.();
      cleanupRef.current = null;
      appRef.current = null;
    };
    // Recreate the Pixi app whenever the graph identity OR the rendering
    // toggles change. Toggling edge visibility re-runs the effect — cheap
    // because we already finished init by then.
  }, [graph, visibleKinds, blastSet]);

  // ---- UI ----
  const error = !seedSize && remoteQuery.error;
  const loading = !seedSize && remoteQuery.isLoading;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Blast Radius</h1>
          <div className="mt-1 text-xs text-slate-500">
            Right-click a node to compute its blast radius. Scroll to zoom, drag to pan.
            {seedSize ? ` · synthetic seed=${seedSize}` : ""}
          </div>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-400">
            zoom {zoomLabel.toFixed(2)}x
          </span>
          <span className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-400">
            {fps} fps
          </span>
          <span
            className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-slate-400"
            title="Active layout engine"
          >
            {layoutEngine === "webgpu"
              ? "WebGPU"
              : layoutEngine === "d3"
                ? "d3-force"
                : "—"}
          </span>
          {blastFrom ? (
            <button
              type="button"
              onClick={() => setBlastFrom(null)}
              className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-rose-300 hover:bg-rose-500/20"
            >
              Clear blast (from {truncate(blastFrom, 20)})
            </button>
          ) : null}
        </div>
      </div>

      <EdgeToggleBar visible={visibleKinds} onChange={setVisibleKinds} />

      <Legend />

      <div
        className="relative rounded-xl border border-slate-800 overflow-hidden"
        style={{ height: 600 }}
      >
        {loading ? (
          <div className="absolute inset-0 flex items-center justify-center text-slate-500">
            Loading graph…
          </div>
        ) : error ? (
          <div className="absolute inset-0 flex items-center justify-center text-rose-400 text-sm px-4 text-center">
            Could not load graph: {(remoteQuery.error as Error).message}. Try
            adding <code>?seed=200</code> to the URL.
          </div>
        ) : graph && graph.nodes.length === 0 ? (
          <div className="absolute inset-0 flex items-center justify-center text-slate-500 text-sm">
            Empty graph. Try <code>?seed=200</code> for a synthetic preview.
          </div>
        ) : null}
        <div ref={containerRef} className="absolute inset-0" />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// UI fragments
// ---------------------------------------------------------------------------

function EdgeToggleBar({
  visible,
  onChange,
}: {
  visible: Set<GraphEdgeKind>;
  onChange: (next: Set<GraphEdgeKind>) => void;
}) {
  function toggle(k: GraphEdgeKind) {
    const next = new Set(visible);
    if (next.has(k)) next.delete(k);
    else next.add(k);
    onChange(next);
  }
  return (
    <fieldset className="flex flex-wrap items-center gap-2">
      <legend className="sr-only">Edge class visibility</legend>
      {ALL_EDGE_KINDS.map((k) => {
        const on = visible.has(k);
        const swatch = EDGE_COLORS[k].toString(16).padStart(6, "0");
        return (
          <button
            key={k}
            type="button"
            onClick={() => toggle(k)}
            aria-pressed={on}
            className={`flex items-center gap-2 rounded border px-2.5 py-1 text-xs transition ${
              on
                ? "border-slate-700 bg-slate-800 text-slate-200"
                : "border-slate-800 bg-slate-900 text-slate-500"
            }`}
          >
            <span
              aria-hidden="true"
              className="inline-block h-2 w-3 rounded-sm"
              style={{ background: `#${swatch}` }}
            />
            {k}
          </button>
        );
      })}
    </fieldset>
  );
}

function Legend() {
  return (
    <div className="flex flex-wrap gap-3 text-xs text-slate-400">
      {(Object.keys(NODE_COLORS) as GraphNodeStatus[]).map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="inline-block h-2.5 w-2.5 rounded-full"
            style={{ background: `#${NODE_COLORS[k].toString(16).padStart(6, "0")}` }}
          />
          {k}
        </span>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function makeCircleTexture(app: Application, size: number, color: number): Texture {
  const g = new Graphics();
  g.circle(size / 2, size / 2, size / 2 - 1).fill(color);
  const tex = app.renderer.generateTexture(g);
  g.destroy();
  return tex;
}

function bfsReachable(graph: GraphPayload, from: string): Set<string> {
  const adj = new Map<string, string[]>();
  for (const e of graph.edges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e.target);
  }
  const out = new Set<string>([from]);
  const q: string[] = [from];
  while (q.length) {
    const cur = q.shift()!;
    for (const next of adj.get(cur) ?? []) {
      if (!out.has(next)) {
        out.add(next);
        q.push(next);
      }
    }
  }
  return out;
}

/**
 * Deterministic synthetic graph for performance testing. ~3 edges per node, a
 * mix of edge kinds and a single root for clean blast-radius demos.
 */
function synthesizeGraph(n: number): GraphPayload {
  const rng = mulberry32(0xa5a5);
  const statuses: GraphNodeStatus[] = [
    "runtime-reachable",
    "static-only",
    "data-sink",
    "safe",
  ];
  const nodes: GraphNode[] = Array.from({ length: n }, (_, i) => {
    const statusIdx = i === 0 ? 0 : Math.floor(rng() * statuses.length);
    return {
      id: `svc-${i}`,
      label: `svc-${i}`,
      status: statuses[statusIdx],
    };
  });
  const edges: GraphEdge[] = [];
  for (let i = 1; i < n; i++) {
    // Each new node attaches to ~1-3 earlier nodes — preferential attachment-ish.
    const targets = new Set<number>();
    const k = 1 + Math.floor(rng() * 3);
    for (let j = 0; j < k; j++) {
      targets.add(Math.floor(rng() * i));
    }
    targets.forEach((t) => {
      const r = rng();
      const kind: GraphEdgeKind =
        r < 0.5 ? "static-dep" : r < 0.85 ? "runtime-call" : "data-sink";
      edges.push({ source: `svc-${i}`, target: `svc-${t}`, kind });
    });
  }
  return { nodes, edges };
}

function mulberry32(seed: number) {
  let s = seed >>> 0;
  return function next(): number {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
