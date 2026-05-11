/// <reference lib="webworker" />
//
// d3-force layout worker.
//
// Protocol (main → worker):
//   { type: "init", nodes: WorkerNode[], links: WorkerLink[] }
//   { type: "reheat", alpha: number }
//   { type: "stop" }
//
// Protocol (worker → main):
//   { type: "tick", positions: Float32Array<[x, y, x, y, ...]>, alpha: number }
//
// We push positions back as a transferable ArrayBuffer to keep the main thread
// free of allocation churn. Identity of each node is implicit by index.

import {
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  type Simulation,
  type SimulationNodeDatum,
  type SimulationLinkDatum,
} from "d3-force";

interface WorkerNode extends SimulationNodeDatum {
  id: string;
}

interface WorkerLink extends SimulationLinkDatum<WorkerNode> {
  // d3-force will resolve source/target to WorkerNode references after start.
}

type InMsg =
  | { type: "init"; nodes: { id: string }[]; links: { source: string; target: string }[] }
  | { type: "reheat"; alpha: number }
  | { type: "stop" };

const ctx: DedicatedWorkerGlobalScope =
  self as unknown as DedicatedWorkerGlobalScope;

let sim: Simulation<WorkerNode, WorkerLink> | null = null;
let nodes: WorkerNode[] = [];
let lastEmit = 0;
const MIN_EMIT_INTERVAL_MS = 16; // ~60fps cap

function emit(alpha: number) {
  const now = performance.now();
  if (now - lastEmit < MIN_EMIT_INTERVAL_MS) return;
  lastEmit = now;
  const buf = new Float32Array(nodes.length * 2);
  for (let i = 0; i < nodes.length; i++) {
    buf[i * 2] = nodes[i].x ?? 0;
    buf[i * 2 + 1] = nodes[i].y ?? 0;
  }
  ctx.postMessage(
    { type: "tick", positions: buf, alpha },
    [buf.buffer],
  );
}

ctx.addEventListener("message", (evt: MessageEvent<InMsg>) => {
  const msg = evt.data;
  if (msg.type === "init") {
    nodes = msg.nodes.map<WorkerNode>((n, i) => ({
      id: n.id,
      // Seed positions on a spiral so the initial frame isn't a singular point.
      x: Math.cos(i * 0.5) * Math.sqrt(i) * 12,
      y: Math.sin(i * 0.5) * Math.sqrt(i) * 12,
    }));
    const links: WorkerLink[] = msg.links.map((l) => ({
      source: l.source,
      target: l.target,
    }));

    sim?.stop();
    sim = forceSimulation<WorkerNode, WorkerLink>(nodes)
      .force(
        "link",
        forceLink<WorkerNode, WorkerLink>(links)
          .id((d) => d.id)
          .distance(60)
          .strength(0.4),
      )
      .force("charge", forceManyBody<WorkerNode>().strength(-90).distanceMax(800))
      .force("center", forceCenter<WorkerNode>(0, 0))
      .force("collide", forceCollide<WorkerNode>().radius(8).strength(0.7))
      .alpha(1)
      .alphaDecay(0.025);

    sim.on("tick", () => emit(sim?.alpha() ?? 0));
    // Emit the seeded positions immediately so the renderer has something.
    emit(1);
  } else if (msg.type === "reheat") {
    sim?.alpha(msg.alpha).restart();
  } else if (msg.type === "stop") {
    sim?.stop();
    sim = null;
    nodes = [];
  }
});

export {}; // mark as module
