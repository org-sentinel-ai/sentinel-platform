export const forceComputeWgsl = `
struct Params {
  nodeCount: u32,
  edgeCount: u32,
  repulsion: f32,
  attraction: f32,
  gravity: f32,
  minDistance: f32,
  idealDistance: f32,
  speedFactor: f32,
};

@group(0) @binding(0) var<storage, read> positions: array<vec2<f32>>;
@group(0) @binding(1) var<storage, read> masses: array<f32>;
@group(0) @binding(2) var<storage, read> edges: array<vec2<u32>>;
@group(0) @binding(3) var<storage, read_write> forces: array<vec2<f32>>;
@group(0) @binding(4) var<uniform> params: Params;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let i = gid.x;
  if (i >= params.nodeCount) { return; }

  let pi = positions[i];
  let mi = masses[i];
  var fx = 0.0;
  var fy = 0.0;

  // Repulsion (O(n²) — acceptable for ≤1k nodes on GPU)
  for (var j = 0u; j < params.nodeCount; j = j + 1u) {
    if (i == j) { continue; }
    let pj = positions[j];
    let dx = pi.x - pj.x;
    let dy = pi.y - pj.y;
    let distSq = dx * dx + dy * dy;
    let dist = sqrt(distSq);
    let d = max(dist, params.minDistance);
    let f = params.repulsion * mi * masses[j] / d;
    fx += f * dx / d;
    fy += f * dy / d;
  }

  // Attraction along edges
  for (var e = 0u; e < params.edgeCount; e = e + 1u) {
    let src = edges[e].x;
    let dst = edges[e].y;
    if (src == i || dst == i) {
      let other = select(dst, src, dst == i);
      let po = positions[other];
      let dx = po.x - pi.x;
      let dy = po.y - pi.y;
      let dist = sqrt(dx * dx + dy * dy);
      let d = max(dist, 0.01);
      let f = params.attraction * (dist - params.idealDistance);
      fx += f * dx / d;
      fy += f * dy / d;
    }
  }

  // Gravity toward center
  let distToCenter = sqrt(pi.x * pi.x + pi.y * pi.y);
  let d = max(distToCenter, 0.01);
  let fg = params.gravity * mi * distToCenter;
  fx -= fg * pi.x / d;
  fy -= fg * pi.y / d;

  forces[i] = vec2<f32>(fx, fy);
}
`;

export const integrationWgsl = `
struct Params {
  nodeCount: u32,
  maxSpeed: f32,
  _pad: vec2<f32>,
};

@group(0) @binding(0) var<storage, read_write> positions: array<vec2<f32>>;
@group(0) @binding(1) var<storage, read> forces: array<vec2<f32>>;
@group(0) @binding(2) var<storage, read> masses: array<f32>;
@group(0) @binding(3) var<storage, read> nodeSpeeds: array<f32>;
@group(0) @binding(4) var<uniform> params: Params;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let i = gid.x;
  if (i >= params.nodeCount) { return; }

  let f = forces[i];
  let m = masses[i];
  let v = nodeSpeeds[i] / m;
  let vx = clamp(f.x * v, -params.maxSpeed, params.maxSpeed);
  let vy = clamp(f.y * v, -params.maxSpeed, params.maxSpeed);

  positions[i] = positions[i] + vec2<f32>(vx, vy);
}
`;
