/// <reference lib="webworker" />
//
// WebGPU-accelerated ForceAtlas2 layout worker.
//
// Protocol (main → worker):
//   { type: "init", nodes: { id: string }[], links: { source: string; target: string }[] }
//   { type: "reheat", alpha: number }
//   { type: "stop" }
//
// Protocol (worker → main):
//   { type: "tick", positions: Float32Array<[x, y, ...]>, alpha: number }
//   { type: "fallback" }  // when WebGPU is unavailable

import { forceComputeWgsl, integrationWgsl } from "./webgpu-layout-shaders";

type InMsg =
  | { type: "init"; nodes: { id: string }[]; links: { source: string; target: string }[] }
  | { type: "reheat"; alpha: number }
  | { type: "stop" };

type OutMsg =
  | { type: "tick"; positions: Float32Array; alpha: number }
  | { type: "fallback" };

const ctx: DedicatedWorkerGlobalScope = self as unknown as DedicatedWorkerGlobalScope;

// ---------------------------------------------------------------------------
// GPU resources
// ---------------------------------------------------------------------------

let device: GPUDevice | null = null;
let forcePipeline: GPUComputePipeline | null = null;
let integratePipeline: GPUComputePipeline | null = null;

let posBuffer: GPUBuffer | null = null;
let forceBuffer: GPUBuffer | null = null;
let massBuffer: GPUBuffer | null = null;
let edgeBuffer: GPUBuffer | null = null;
let nodeSpeedBuffer: GPUBuffer | null = null;
let paramBuffer: GPUBuffer | null = null;
let paramIntegrationBuffer: GPUBuffer | null = null;
let readbackBuffer: GPUBuffer | null = null;

let bindGroupForce: GPUBindGroup | null = null;
let bindGroupIntegrate: GPUBindGroup | null = null;

// ---------------------------------------------------------------------------
// Layout state
// ---------------------------------------------------------------------------

let nodeCount = 0;
let edgeCount = 0;
let intervalId: ReturnType<typeof setInterval> | null = null;
let lastEmit = 0;
const MIN_EMIT_INTERVAL_MS = 16;

let globalSpeed = 1.0;
let nodeSpeeds: Float32Array = new Float32Array(0);
let prevForces: Float32Array | null = null;

// ---------------------------------------------------------------------------
// GPU init
// ---------------------------------------------------------------------------

async function initGPU(): Promise<boolean> {
  if (!navigator.gpu) {
    return false;
  }

  let adapter: GPUAdapter | null = null;
  try {
    adapter = await navigator.gpu.requestAdapter();
  } catch {
    return false;
  }
  if (!adapter) {
    return false;
  }

  try {
    device = await adapter.requestDevice();
  } catch {
    return false;
  }
  if (!device) {
    return false;
  }

  device.lost.then((info) => {
    ctx.postMessage({ type: "fallback" } as OutMsg);
    cleanup();
    // eslint-disable-next-line no-console
    console.error("WebGPU device lost:", info.reason, info.message);
  });

  const forceModule = device.createShaderModule({
    code: forceComputeWgsl,
    label: "forceatlas2-force",
  });

  const integrateModule = device.createShaderModule({
    code: integrationWgsl,
    label: "forceatlas2-integrate",
  });

  forcePipeline = device.createComputePipeline({
    layout: "auto",
    compute: { module: forceModule, entryPoint: "main" },
  });

  integratePipeline = device.createComputePipeline({
    layout: "auto",
    compute: { module: integrateModule, entryPoint: "main" },
  });

  return true;
}

// ---------------------------------------------------------------------------
// Buffer creation
// ---------------------------------------------------------------------------

async function createBuffers(
  nodes: { id: string }[],
  links: { source: string; target: string }[],
): Promise<void> {
  if (!device || !forcePipeline || !integratePipeline) return;

  nodeCount = nodes.length;
  edgeCount = links.length;

  const idToIndex = new Map<string, number>();
  const positions = new Float32Array(nodeCount * 2);
  for (let i = 0; i < nodeCount; i++) {
    idToIndex.set(nodes[i].id, i);
    // Seed on a spiral so the first frame is not a singular point.
    positions[i * 2] = Math.cos(i * 0.5) * Math.sqrt(i) * 12;
    positions[i * 2 + 1] = Math.sin(i * 0.5) * Math.sqrt(i) * 12;
  }

  // Mass = degree + 1
  const masses = new Float32Array(nodeCount).fill(1.0);
  for (const l of links) {
    const s = idToIndex.get(l.source);
    const t = idToIndex.get(l.target);
    if (s !== undefined) masses[s] += 1.0;
    if (t !== undefined) masses[t] += 1.0;
  }

  const edges = new Uint32Array(edgeCount * 2);
  for (let i = 0; i < edgeCount; i++) {
    edges[i * 2] = idToIndex.get(links[i].source) ?? 0;
    edges[i * 2 + 1] = idToIndex.get(links[i].target) ?? 0;
  }

  // Position buffer (read in force pass, read_write in integrate pass)
  posBuffer = device.createBuffer({
    size: positions.byteLength,
    usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST,
    mappedAtCreation: true,
  });
  new Float32Array(posBuffer.getMappedRange()).set(positions);
  posBuffer.unmap();

  // Force buffer (read_write in force pass, read in integrate pass)
  forceBuffer = device.createBuffer({
    size: nodeCount * 2 * 4,
    usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
  });

  // Mass buffer (read-only)
  massBuffer = device.createBuffer({
    size: masses.byteLength,
    usage: GPUBufferUsage.STORAGE,
    mappedAtCreation: true,
  });
  new Float32Array(massBuffer.getMappedRange()).set(masses);
  massBuffer.unmap();

  // Edge buffer (read-only)
  edgeBuffer = device.createBuffer({
    size: edges.byteLength,
    usage: GPUBufferUsage.STORAGE,
    mappedAtCreation: true,
  });
  new Uint32Array(edgeBuffer.getMappedRange()).set(edges);
  edgeBuffer.unmap();

  // Per-node speed buffer (read-only in integrate pass, written from CPU)
  nodeSpeeds = new Float32Array(nodeCount).fill(globalSpeed);
  nodeSpeedBuffer = device.createBuffer({
    size: nodeSpeeds.byteLength,
    usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
  });
  device.queue.writeBuffer(nodeSpeedBuffer, 0, nodeSpeeds.buffer);

  // Readback buffer for retrieving positions + forces from GPU
  readbackBuffer = device.createBuffer({
    size: nodeCount * 2 * 4 * 2, // positions + forces
    usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
  });

  // Uniform buffers
  paramBuffer = device.createBuffer({
    size: 7 * 4,
    usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
  });

  paramIntegrationBuffer = device.createBuffer({
    size: 4 * 4,
    usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
  });

  // Bind groups
  const forceLayout = forcePipeline.getBindGroupLayout(0);
  bindGroupForce = device.createBindGroup({
    layout: forceLayout,
    entries: [
      { binding: 0, resource: { buffer: posBuffer } },
      { binding: 1, resource: { buffer: massBuffer } },
      { binding: 2, resource: { buffer: edgeBuffer } },
      { binding: 3, resource: { buffer: forceBuffer } },
      { binding: 4, resource: { buffer: paramBuffer } },
    ],
  });

  const integrateLayout = integratePipeline.getBindGroupLayout(0);
  bindGroupIntegrate = device.createBindGroup({
    layout: integrateLayout,
    entries: [
      { binding: 0, resource: { buffer: posBuffer } },
      { binding: 1, resource: { buffer: forceBuffer } },
      { binding: 2, resource: { buffer: massBuffer } },
      { binding: 3, resource: { buffer: nodeSpeedBuffer } },
      { binding: 4, resource: { buffer: paramIntegrationBuffer } },
    ],
  });
}

// ---------------------------------------------------------------------------
// Tick — one simulation step on GPU
// ---------------------------------------------------------------------------

async function tick(): Promise<void> {
  if (!device || !forcePipeline || !integratePipeline || !bindGroupForce || !bindGroupIntegrate) return;

  // Update force params
  const forceParams = new ArrayBuffer(7 * 4);
  const forceParamsView = new DataView(forceParams);
  forceParamsView.setUint32(0, nodeCount, true);
  forceParamsView.setUint32(4, edgeCount, true);
  forceParamsView.setFloat32(8, 1.0, true);   // repulsion
  forceParamsView.setFloat32(12, 0.01, true); // attraction
  forceParamsView.setFloat32(16, 0.01, true); // gravity
  forceParamsView.setFloat32(20, 1.0, true);  // minDistance
  forceParamsView.setFloat32(24, 50.0, true); // idealDistance
  forceParamsView.setFloat32(28, globalSpeed, true); // speedFactor
  device.queue.writeBuffer(paramBuffer!, 0, forceParams);

  // Update integration params
  const intParams = new ArrayBuffer(4 * 4);
  const intParamsView = new DataView(intParams);
  intParamsView.setUint32(0, nodeCount, true);
  intParamsView.setFloat32(4, 10.0, true); // maxSpeed
  device.queue.writeBuffer(paramIntegrationBuffer!, 0, intParams);

  // Update node speeds
  device.queue.writeBuffer(nodeSpeedBuffer!, 0, nodeSpeeds.buffer);

  const encoder = device.createCommandEncoder();

  const pass1 = encoder.beginComputePass();
  pass1.setPipeline(forcePipeline);
  pass1.setBindGroup(0, bindGroupForce);
  pass1.dispatchWorkgroups(Math.ceil(nodeCount / 64));
  pass1.end();

  const pass2 = encoder.beginComputePass();
  pass2.setPipeline(integratePipeline);
  pass2.setBindGroup(0, bindGroupIntegrate);
  pass2.dispatchWorkgroups(Math.ceil(nodeCount / 64));
  pass2.end();

  encoder.copyBufferToBuffer(posBuffer!, 0, readbackBuffer!, 0, nodeCount * 2 * 4);
  encoder.copyBufferToBuffer(
    forceBuffer!,
    0,
    readbackBuffer!,
    nodeCount * 2 * 4,
    nodeCount * 2 * 4,
  );

  device.queue.submit([encoder.finish()]);

  // Read back positions + forces
  await readbackBuffer!.mapAsync(GPUMapMode.READ);
  const all = new Float32Array(readbackBuffer!.getMappedRange());
  const readPositions = new Float32Array(nodeCount * 2);
  const forces = new Float32Array(nodeCount * 2);
  readPositions.set(all.subarray(0, nodeCount * 2));
  forces.set(all.subarray(nodeCount * 2));
  readbackBuffer!.unmap();

  // Speed / vergence auto-adjustment (CPU-side, ForceAtlas2 style)
  if (prevForces) {
    let totalTraction = 0.0;
    let totalSwinging = 0.0;
    for (let i = 0; i < nodeCount; i++) {
      const fx = forces[i * 2];
      const fy = forces[i * 2 + 1];
      const pfx = prevForces[i * 2];
      const pfy = prevForces[i * 2 + 1];
      const traction = Math.hypot(fx, fy);
      const swinging = Math.hypot(fx - pfx, fy - pfy);
      totalTraction += traction;
      totalSwinging += swinging;
      // Local speed dampening per node
      nodeSpeeds[i] = globalSpeed / (1.0 + Math.sqrt(swinging));
    }
    if (totalSwinging > 0.001) {
      globalSpeed = globalSpeed * (totalTraction / totalSwinging) * 0.05;
    }
    globalSpeed = Math.max(0.01, Math.min(globalSpeed, 5.0));
  } else {
    nodeSpeeds.fill(globalSpeed);
  }
  prevForces = new Float32Array(forces);

  const alpha = Math.min(1.0, globalSpeed * 2.0);
  emitPositions(readPositions, alpha);
}

function emitPositions(positions: Float32Array, alpha: number): void {
  const now = performance.now();
  if (now - lastEmit < MIN_EMIT_INTERVAL_MS) return;
  lastEmit = now;
  ctx.postMessage({ type: "tick", positions: positions.slice(), alpha } as OutMsg);
}

function startLoop(): void {
  if (intervalId !== null) {
    clearInterval(intervalId);
  }
  // For >1k nodes degrade gracefully to ~30 fps to keep the renderer smooth.
  const intervalMs = nodeCount > 1000 ? 33 : 16;
  intervalId = setInterval(() => {
    tick().catch((err) => {
      // eslint-disable-next-line no-console
      console.error("WebGPU layout tick failed:", err);
      ctx.postMessage({ type: "fallback" } as OutMsg);
      cleanup();
    });
  }, intervalMs);
}

function stopLoop(): void {
  if (intervalId !== null) {
    clearInterval(intervalId);
    intervalId = null;
  }
}

function cleanup(): void {
  stopLoop();
  readbackBuffer?.destroy();
  posBuffer?.destroy();
  forceBuffer?.destroy();
  massBuffer?.destroy();
  edgeBuffer?.destroy();
  nodeSpeedBuffer?.destroy();
  paramBuffer?.destroy();
  paramIntegrationBuffer?.destroy();
  device?.destroy();

  readbackBuffer = null;
  posBuffer = null;
  forceBuffer = null;
  massBuffer = null;
  edgeBuffer = null;
  nodeSpeedBuffer = null;
  paramBuffer = null;
  paramIntegrationBuffer = null;
  device = null;
  forcePipeline = null;
  integratePipeline = null;
  bindGroupForce = null;
  bindGroupIntegrate = null;
  prevForces = null;
}

// ---------------------------------------------------------------------------
// Message handlers
// ---------------------------------------------------------------------------

ctx.addEventListener("message", async (evt: MessageEvent<InMsg>) => {
  const msg = evt.data;

  if (msg.type === "init") {
    cleanup();
    const ok = await initGPU();
    if (!ok) {
      ctx.postMessage({ type: "fallback" } as OutMsg);
      return;
    }
    await createBuffers(msg.nodes, msg.links);
    globalSpeed = 1.0;
    prevForces = null;
    startLoop();

    // Emit seeded positions immediately so the renderer has something.
    if (posBuffer && device && readbackBuffer) {
      const encoder = device.createCommandEncoder();
      encoder.copyBufferToBuffer(posBuffer, 0, readbackBuffer, 0, nodeCount * 2 * 4);
      device.queue.submit([encoder.finish()]);
      await readbackBuffer.mapAsync(GPUMapMode.READ);
      const seeded = new Float32Array(nodeCount * 2);
      seeded.set(new Float32Array(readbackBuffer.getMappedRange()).subarray(0, nodeCount * 2));
      readbackBuffer.unmap();
      emitPositions(seeded, 1.0);
    }
  } else if (msg.type === "reheat") {
    globalSpeed = Math.max(0.1, msg.alpha);
    prevForces = null;
    nodeSpeeds.fill(globalSpeed);
    if (!intervalId) {
      startLoop();
    }
  } else if (msg.type === "stop") {
    cleanup();
  }
});

export {};
