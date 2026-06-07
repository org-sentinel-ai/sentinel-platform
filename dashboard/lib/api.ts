// Shared API client for Sentinel control-plane.
// Single source of truth for the API base URL. In Next.js client code we go
// through the rewrite in next.config.js (default base = ""), so requests hit
// /api/v1/... on the same origin. NEXT_PUBLIC_API_URL lets advanced users
// point directly at a remote control plane.

export const API_BASE: string =
  typeof process !== "undefined" && process.env.NEXT_PUBLIC_API_URL
    ? process.env.NEXT_PUBLIC_API_URL.replace(/\/$/, "")
    : "";

// ---------------------------------------------------------------------------
// Types — these mirror the control-plane response shapes. Fields the back-end
// has not yet implemented are optional so the UI degrades gracefully against
// empty data.
// ---------------------------------------------------------------------------

export interface Alert {
  id: string;
  alert_id: string;
  created_at: string;
  severity: string;
  status: string;
  service_name: string | null;
  namespace: string | null;
  package_name: string | null;
  package_version: string | null;
  anomaly_type: string | null;
  score: number | null;
  blocked: boolean;
}

export interface AlertDetail extends Alert {
  resolved_at: string | null;
  rule_id: string | null;
  rule_name: string | null;
  assigned_to: string | null;
  notes: string | null;
  // Remediation / Week 4–5 fields.
  safe_pin_pr_url: string | null;
  safe_pin_pr_status: string | null;
  safe_pin_patch?: SafePinPatch | null;
  safe_pin_ci_status?: string | null;
  post_mortem_url: string | null;
  post_mortem_md?: string | null;
  // Capability drift.
  drift?: boolean;
  declared_capabilities?: string[];
  observed_capabilities?: string[];
  // Networking facts used by "Block this".
  dst_ip?: string | null;
  dst_cidr?: string | null;
  dst_port?: number | null;
}

export interface SafePinPatch {
  pr_url: string;
  pr_number?: number;
  title: string;
  status: "open" | "merged" | "closed" | string;
  ci_status?: "pending" | "success" | "failure" | string;
  base_branch?: string;
  head_branch?: string;
  files_changed?: string[];
}

export interface Policy {
  name: string;
  id?: string;
  action: "block" | "alert" | "shadow" | string;
  match: PolicyMatch;
  created_by?: string | null;
  created_at: string;
  expires_at?: string | null;
  status?: "active" | "expired" | string;
  yaml?: string;
}

export interface PolicyMatch {
  service?: string | null;
  package?: string | null;
  dst_cidr?: string | null;
  dst_port?: number | null;
}

export interface PolicyAuditEntry {
  id: string;
  policy_name: string;
  action: string; // created, updated, deleted, applied
  actor: string;
  at: string;
  diff?: string | null;
}

export interface CreatePolicyRequest {
  name: string;
  action: "block" | "alert" | "shadow";
  match: PolicyMatch;
  expires_at?: string | null;
  yaml?: string;
}

export interface Service {
  service_id: string;
  service_name: string;
  namespace: string;
  primary_language: string;
  risk_score: number | null;
  open_alert_count: number;
  last_seen: string | null;
}

export interface Suppression {
  id: string;
  scope: "service" | "package" | "dst_ip" | string;
  value: string;
  expires_at?: string | null;
  created_at: string;
  created_by?: string | null;
}

export interface CreateSuppressionRequest {
  scope: "service" | "package" | "dst_ip";
  value: string;
  expires_at?: string | null;
}

export type GraphNodeStatus =
  | "runtime-reachable"
  | "static-only"
  | "data-sink"
  | "safe";

export interface GraphNode {
  id: string;
  label: string;
  status: GraphNodeStatus;
  language?: string;
  namespace?: string;
}

export type GraphEdgeKind = "static-dep" | "runtime-call" | "data-sink";

export interface GraphEdge {
  source: string;
  target: string;
  kind: GraphEdgeKind;
  weight?: number;
}

export interface GraphPayload {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface BlastRadiusResponse {
  from: string;
  reachable_node_ids: string[];
  reachable_edge_indices?: number[];
  // Optional path data; safe to ignore in the UI.
  paths?: { source: string; target: string }[];
}

export interface IncidentEvent {
  time: string;
  label: string;
}

export interface IncidentReport {
  alert: AlertDetail;
  graph?: GraphPayload;
  blastRadius?: BlastRadiusResponse;
  events: IncidentEvent[];
  mttrSeconds?: number;
}

// ---------------------------------------------------------------------------
// Simulation
// ---------------------------------------------------------------------------

export interface SimulationPath {
  source: string;
  target: string;
}

export interface LatencyImpact {
  baseline_p50?: number;
  baseline_p99?: number;
  simulated_p50?: number;
  simulated_p99?: number;
}

export interface SimulationResponse {
  simulation_id?: string;
  broken_paths?: SimulationPath[];
  degraded_paths?: SimulationPath[];
  surviving_paths_count?: number;
  latency_impact?: LatencyImpact;
}

export interface SimulationRequest {
  node_id: string;
  action: "BLOCK" | "QUARANTINE" | "ISOLATE" | string;
}

// ---------------------------------------------------------------------------
// fetch wrapper
// ---------------------------------------------------------------------------

export class ApiError extends Error {
  status: number;
  body: string;
  constructor(status: number, body: string) {
    super(`HTTP ${status}: ${body || "(no body)"}`);
    this.status = status;
    this.body = body;
  }
}

async function request<T>(
  path: string,
  init?: RequestInit & { parse?: "json" | "text" | "none" },
): Promise<T> {
  const url = `${API_BASE}${path}`;
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (init?.body && !(init.body instanceof FormData)) {
    headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
  }

  const res = await fetch(url, { ...init, headers });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new ApiError(res.status, text);
  }
  if (init?.parse === "text") return (await res.text()) as unknown as T;
  if (init?.parse === "none" || res.status === 204) {
    return undefined as unknown as T;
  }
  // Some control-plane endpoints return empty bodies on success.
  const text = await res.text();
  if (!text) return undefined as unknown as T;
  return JSON.parse(text) as T;
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

export const alertsApi = {
  list: () => request<{ alerts: Alert[]; total?: number }>("/api/v1/alerts"),
  get: (id: string) => request<AlertDetail>(`/api/v1/alerts/${id}`),
  ack: (id: string) =>
    request<void>(`/api/v1/alerts/${id}/ack`, { method: "POST", parse: "none" }),
  resolve: (id: string) =>
    request<void>(`/api/v1/alerts/${id}/resolve`, {
      method: "POST",
      parse: "none",
    }),
  suppress: (id: string) =>
    request<void>(`/api/v1/alerts/${id}/suppress`, {
      method: "POST",
      parse: "none",
    }),
};

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

export const policiesApi = {
  list: () =>
    request<{ policies: Policy[] }>("/api/v1/policies").then(
      (r) => r.policies ?? [],
    ),
  get: (name: string) => request<Policy>(`/api/v1/policies/${name}`),
  create: (body: CreatePolicyRequest) =>
    request<Policy>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  delete: (name: string) =>
    request<void>(`/api/v1/policies/${name}`, {
      method: "DELETE",
      parse: "none",
    }),
  audit: (name: string) =>
    request<{ entries: PolicyAuditEntry[] }>(
      `/api/v1/policies/${name}/audit`,
    ).then((r) => r.entries ?? []),
};

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

export const servicesApi = {
  list: () =>
    request<{ services: Service[]; total?: number }>("/api/v1/services").then(
      (r) => r.services ?? [],
    ),
};

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

export const suppressionsApi = {
  list: () =>
    request<{ suppressions: Suppression[] }>("/api/v1/suppressions").then(
      (r) => r.suppressions ?? [],
    ),
  create: (body: CreateSuppressionRequest) =>
    request<Suppression>("/api/v1/suppressions", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  delete: (id: string) =>
    request<void>(`/api/v1/suppressions/${id}`, {
      method: "DELETE",
      parse: "none",
    }),
};

// ---------------------------------------------------------------------------
// Graph
// ---------------------------------------------------------------------------

export const graphApi = {
  services: () => request<GraphPayload>("/api/v1/graph/services"),
  blastRadius: (from: string) =>
    request<BlastRadiusResponse>(
      `/api/v1/graph/blast-radius?from=${encodeURIComponent(from)}`,
    ),
};

// ---------------------------------------------------------------------------
// Report builder
// ---------------------------------------------------------------------------

export async function fetchAlertForReport(
  id: string,
): Promise<IncidentReport> {
  const alert = await alertsApi.get(id);
  let graph: GraphPayload | undefined;
  let blastRadius: BlastRadiusResponse | undefined;

  if (alert.service_name) {
    try {
      graph = await graphApi.services();
      blastRadius = await graphApi.blastRadius(alert.service_name);
    } catch {
      // Graph data is best-effort.
    }
  }

  const events: IncidentEvent[] = [];
  events.push({
    time: alert.created_at,
    label: `Alert created — ${alert.severity} severity (${alert.anomaly_type || "unknown type"})`,
  });
  if (alert.blocked) {
    events.push({
      time: alert.created_at,
      label: "Traffic blocked by policy",
    });
  }
  if (alert.safe_pin_patch) {
    events.push({
      time: alert.created_at,
      label: `Safe-Pin PR opened: ${alert.safe_pin_patch.title}`,
    });
  }
  if (alert.resolved_at) {
    events.push({
      time: alert.resolved_at,
      label: "Alert resolved",
    });
  }
  events.sort(
    (a, b) => new Date(a.time).getTime() - new Date(b.time).getTime(),
  );

  let mttrSeconds: number | undefined;
  if (alert.created_at && alert.resolved_at) {
    mttrSeconds = Math.round(
      (new Date(alert.resolved_at).getTime() -
        new Date(alert.created_at).getTime()) /
        1000,
    );
  }

  return { alert, graph, blastRadius, events, mttrSeconds };
}

// ---------------------------------------------------------------------------
// Helpers shared between client components
// ---------------------------------------------------------------------------
// Billing
// ---------------------------------------------------------------------------

export interface SubscriptionResponse {
  customer_id: string;
  subscription_id: string;
  status: string;
  plan: string;
}

export interface InvoicePreviewResponse {
  invoice_id: string;
  amount_due: number;
  currency: string;
}

export const billingApi = {
  subscribe: (body: { tenant_id: string; email: string; plan: string }) =>
    request<SubscriptionResponse>("/api/v1/billing/subscribe", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  invoice: (customerId: string) =>
    request<InvoicePreviewResponse>(
      `/api/v1/billing/invoice?customer_id=${encodeURIComponent(customerId)}`,
    ),
};

// ---------------------------------------------------------------------------
// Helpers shared between client components
// ---------------------------------------------------------------------------

/** Coerce a /32 address to a /24 CIDR for sensible default block rules. */
export function ipToCidr24(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  return `${m[1]}.${m[2]}.${m[3]}.0/24`;
}

// ---------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------

export const simulateApi = {
  create: (body: SimulationRequest) =>
    request<SimulationResponse>("/api/v1/simulate", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  get: (id: string) =>
    request<SimulationResponse>(`/api/v1/simulate/${encodeURIComponent(id)}`),
};

// ---------------------------------------------------------------------------
// KPIs
// ---------------------------------------------------------------------------

export interface KPIMetrics {
  prs_merged_within_7_days_pct: number;
  kills_flagged_pre_install_pct: number;
  pre_cve_count: number;
  avg_install_to_first_kill_days: number;
}

export const kpiApi = {
  get: () => request<KPIMetrics>("/api/v1/kpis"),
};
