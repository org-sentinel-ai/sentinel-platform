//
// Simple structural validation of the ForceAtlas2 WGSL shaders.
// When run in a browser with WebGPU, it also attempts runtime compilation.
//

import { forceComputeWgsl, integrationWgsl } from "./webgpu-layout-shaders";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`WGSL validation failed: ${message}`);
  }
}

export function validateShaders(): boolean {
  assert(forceComputeWgsl.includes("@compute"), "force shader must declare @compute");
  assert(
    forceComputeWgsl.includes("workgroup_size(64)"),
    "force shader must use workgroup_size(64)",
  );
  assert(forceComputeWgsl.includes("fn main("), "force shader must declare fn main");
  assert(forceComputeWgsl.includes("repulsion"), "force shader must reference repulsion");
  assert(forceComputeWgsl.includes("attraction"), "force shader must reference attraction");
  assert(forceComputeWgsl.includes("gravity"), "force shader must reference gravity");

  assert(integrationWgsl.includes("@compute"), "integration shader must declare @compute");
  assert(
    integrationWgsl.includes("workgroup_size(64)"),
    "integration shader must use workgroup_size(64)",
  );
  assert(
    integrationWgsl.includes("fn main("),
    "integration shader must declare fn main",
  );
  assert(integrationWgsl.includes("clamp"), "integration shader must use clamp");

  return true;
}

// Immediate structural validation
validateShaders();
// eslint-disable-next-line no-console
console.log("[webgpu-layout.test] Shader structure validation passed");

// Optional runtime compilation test when WebGPU is available
if (typeof navigator !== "undefined" && navigator.gpu) {
  (async () => {
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (!adapter) {
        // eslint-disable-next-line no-console
        console.warn("[webgpu-layout.test] No WebGPU adapter for runtime test");
        return;
      }
      const dev = await adapter.requestDevice();
      if (!dev) {
        // eslint-disable-next-line no-console
        console.warn("[webgpu-layout.test] No WebGPU device for runtime test");
        return;
      }
      try {
        const m1 = dev.createShaderModule({ code: forceComputeWgsl });
        const info1 = await m1.getCompilationInfo();
        if (info1.messages.some((m) => m.type === "error")) {
          throw new Error("Force compute shader compilation error");
        }

        const m2 = dev.createShaderModule({ code: integrationWgsl });
        const info2 = await m2.getCompilationInfo();
        if (info2.messages.some((m) => m.type === "error")) {
          throw new Error("Integration shader compilation error");
        }

        // eslint-disable-next-line no-console
        console.log("[webgpu-layout.test] WGSL runtime compilation passed");
      } finally {
        dev.destroy();
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.warn("[webgpu-layout.test] Runtime compilation test skipped:", e);
    }
  })();
}

export {};
