"use client";

import type {
  IncidentReport,
  GraphPayload,
  BlastRadiusResponse,
} from "@/lib/api";

export function generateIncidentHTML(incident: IncidentReport): string {
  const { alert, events, graph, blastRadius, mttrSeconds } = incident;

  const summaryRows = [
    { label: "Severity", value: alert.severity },
    { label: "Service", value: alert.service_name || "—" },
    {
      label: "Package",
      value: alert.package_name
        ? `${alert.package_name}@${alert.package_version || "?"}`
        : "—",
    },
    {
      label: "Timestamp",
      value: new Date(alert.created_at).toLocaleString(),
    },
    { label: "Status", value: alert.status },
    { label: "Blocked", value: alert.blocked ? "Yes" : "No" },
  ]
    .map(
      (r) => `
    <tr>
      <td style="padding:4px 0;border-bottom:1px solid #1e293b;color:#64748b;">${escapeHtml(r.label)}</td>
      <td style="padding:4px 0;border-bottom:1px solid #1e293b;text-align:right;">${escapeHtml(r.value)}</td>
    </tr>
  `,
    )
    .join("");

  const timelineHtml = events
    .map(
      (ev) => `
    <div style="display:flex;gap:12px;font-size:12px;margin-bottom:8px;">
      <span style="color:#64748b;flex-shrink:0;width:160px;">${new Date(ev.time).toLocaleString()}</span>
      <span style="color:#e2e8f0;">${escapeHtml(ev.label)}</span>
    </div>
  `,
    )
    .join("");

  const safePinHtml = alert.safe_pin_patch
    ? `<div style="font-size:12px;color:#e2e8f0;">
        <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
          <span style="color:#64748b;">PR</span>
          <a href="${escapeHtml(alert.safe_pin_patch.pr_url)}" style="color:#34d399;text-decoration:underline;">${escapeHtml(alert.safe_pin_patch.title)}</a>
        </div>
        <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
          <span style="color:#64748b;">Status</span>
          <span>${escapeHtml(alert.safe_pin_patch.status)}</span>
        </div>
        <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
          <span style="color:#64748b;">CI</span>
          <span>${escapeHtml(alert.safe_pin_patch.ci_status ?? "—")}</span>
        </div>
        ${
          alert.safe_pin_patch.files_changed &&
          alert.safe_pin_patch.files_changed.length > 0
            ? `<div style="margin-top:8px;">
                <span style="color:#64748b;">Files changed:</span>
                <ul style="margin-top:4px;padding-left:16px;">
                  ${alert.safe_pin_patch.files_changed
                    .map(
                      (f) =>
                        `<li style="font-family:monospace;font-size:11px;color:#cbd5e1;background:#1e293b;padding:2px 6px;border-radius:4px;margin-bottom:4px;">${escapeHtml(f)}</li>`,
                    )
                    .join("")}
                </ul>
              </div>`
            : ""
        }
      </div>`
    : `<p style="color:#64748b;font-size:12px;">No Safe-Pin patch available.</p>`;

  const postMortemSection = alert.post_mortem_md
    ? `<section>
        <h2>Post-mortem</h2>
        <div style="font-size:12px;color:#e2e8f0;line-height:1.5;">
          ${simpleMarkdownToHtml(alert.post_mortem_md)}
        </div>
      </section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinel Incident Report — ${escapeHtml(alert.alert_id)}</title>
<style>
body { margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; line-height: 1.5; }
h1 { font-size: 20px; font-weight: 700; color: #34d399; margin: 0 0 16px; }
h2 { font-size: 12px; font-weight: 600; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 12px; }
section { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
table { width: 100%; border-collapse: collapse; }
td { padding: 4px 0; border-bottom: 1px solid #1e293b; }
a { color: #34d399; }
</style>
</head>
<body>
  <h1>Sentinel Incident Report</h1>
  <section>
    <h2>Executive Summary</h2>
    <table>
      <tbody>
        ${summaryRows}
      </tbody>
    </table>
  </section>
  <section>
    <h2>Timeline</h2>
    ${timelineHtml}
  </section>
  <section>
    <h2>Blast Radius</h2>
    ${renderBlastRadiusSVG(graph, blastRadius)}
  </section>
  <section>
    <h2>Remediation</h2>
    ${safePinHtml}
  </section>
  <section>
    <h2>MTTR Estimate</h2>
    <p style="font-size:12px;color:#e2e8f0;margin:0;">${formatMTTR(mttrSeconds)}</p>
  </section>
  ${postMortemSection}
</body>
</html>`;
}

/**
 * Top-level entry point used by the report UI. Honours the
 * `NEXT_PUBLIC_USE_SERVER_PDF` env flag: when set to `"true"` we POST to
 * the forensics service for a high-fidelity, real-vector PDF; otherwise
 * we fall back to the client-side html2canvas + jsPDF renderer below.
 *
 * If the server path 503s (WeasyPrint not installed in that deployment),
 * we transparently fall back to the client-side path so the UI keeps
 * working.
 */
export async function generateIncidentPDFAuto(
  incident: IncidentReport,
): Promise<Blob> {
  const useServer =
    typeof process !== "undefined" &&
    process.env &&
    process.env.NEXT_PUBLIC_USE_SERVER_PDF === "true";

  if (useServer) {
    try {
      return await generatePdfViaServer(incident);
    } catch (err) {
      // 503 = server build lacks WeasyPrint; degrade gracefully.
      console.warn(
        "Server-side PDF unavailable, falling back to client-side renderer:",
        err,
      );
    }
  }
  return generateIncidentPDF(incident);
}

/**
 * High-fidelity, server-rendered PDF via the forensics WeasyPrint route.
 * The dashboard sends summary + post-mortem markdown plus an SVG blast
 * radius; the service renders a Sentinel-branded template into a PDF
 * with real text selection and vector graphics.
 */
export async function generatePdfViaServer(
  incident: IncidentReport,
): Promise<Blob> {
  const forensicsUrl =
    (typeof process !== "undefined" &&
      process.env &&
      process.env.NEXT_PUBLIC_FORENSICS_URL) ||
    "http://localhost:8082";

  const { alert, graph, blastRadius } = incident;

  const body = {
    title: "Sentinel Incident Report",
    alert_id: alert.alert_id,
    severity: alert.severity ?? "MEDIUM",
    summary_md: buildSummaryMarkdown(incident),
    post_mortem_md: alert.post_mortem_md ?? null,
    blast_radius_svg: renderBlastRadiusSVG(graph, blastRadius),
    generated_at: new Date().toISOString(),
  };

  const res = await fetch(`${forensicsUrl}/v1/reports/pdf`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(
      `Server-side PDF render failed (${res.status}): ${detail || res.statusText}`,
    );
  }

  return await res.blob();
}

/**
 * Trigger a browser download of a PDF blob. Wraps the standard
 * blob-URL + anchor-click dance so callers don't repeat it.
 */
export function triggerPdfDownload(blob: Blob, filename: string): void {
  if (typeof document === "undefined") return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Revoke on next tick so Safari has a chance to start the download.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildSummaryMarkdown(incident: IncidentReport): string {
  const { alert, mttrSeconds } = incident;
  const pkg = alert.package_name
    ? `${alert.package_name}@${alert.package_version || "?"}`
    : "—";
  return [
    `**Severity:** ${alert.severity}`,
    `**Service:** ${alert.service_name || "—"}`,
    `**Package:** ${pkg}`,
    `**Timestamp:** ${new Date(alert.created_at).toISOString()}`,
    `**Status:** ${alert.status}`,
    `**Blocked:** ${alert.blocked ? "Yes" : "No"}`,
    `**MTTR:** ${formatMTTR(mttrSeconds)}`,
  ].join("\n\n");
}

export async function generateIncidentPDF(
  incident: IncidentReport,
): Promise<Blob> {
  if (typeof document === "undefined") {
    throw new Error("PDF generation is only available in the browser");
  }

  const [{ default: html2canvas }, { jsPDF }] = await Promise.all([
    import("html2canvas"),
    import("jspdf"),
  ]);

  const html = generateIncidentHTML(incident);
  const { body, style } = extractBodyAndStyle(html);

  const container = document.createElement("div");
  container.style.position = "absolute";
  container.style.left = "-9999px";
  container.style.top = "0";
  container.style.width = "800px";
  container.style.background = "#0f172a";

  const styleEl = document.createElement("style");
  styleEl.textContent = style;
  container.appendChild(styleEl);

  const bodyEl = document.createElement("div");
  bodyEl.innerHTML = body;
  container.appendChild(bodyEl);

  document.body.appendChild(container);

  // Allow layout to settle
  await new Promise((resolve) => requestAnimationFrame(resolve));

  const canvas = await html2canvas(container, {
    scale: 2,
    useCORS: true,
    backgroundColor: "#0f172a",
  });

  document.body.removeChild(container);

  const pdf = new jsPDF("p", "mm", "a4");
  const pdfWidth = pdf.internal.pageSize.getWidth();
  const pdfHeight = pdf.internal.pageSize.getHeight();
  const imgData = canvas.toDataURL("image/png");
  const imgWidth = canvas.width;
  const imgHeight = canvas.height;
  const ratio = pdfWidth / imgWidth;
  const scaledHeight = imgHeight * ratio;

  let heightLeft = scaledHeight;
  let position = 0;

  pdf.addImage(imgData, "PNG", 0, position, pdfWidth, scaledHeight);
  heightLeft -= pdfHeight;

  while (heightLeft > 0) {
    position = heightLeft - scaledHeight;
    pdf.addPage();
    pdf.addImage(imgData, "PNG", 0, position, pdfWidth, scaledHeight);
    heightLeft -= pdfHeight;
  }

  return pdf.output("blob");
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function extractBodyAndStyle(fullHtml: string): {
  body: string;
  style: string;
} {
  const bodyMatch = fullHtml.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  const styleMatch = fullHtml.match(/<style[^>]*>([\s\S]*?)<\/style>/i);
  return {
    body: bodyMatch ? bodyMatch[1].trim() : fullHtml,
    style: styleMatch ? styleMatch[1].trim() : "",
  };
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatMTTR(seconds?: number): string {
  if (seconds == null) return "Ongoing";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const parts: string[] = [];
  if (h > 0) parts.push(`${h}h`);
  if (m > 0) parts.push(`${m}m`);
  if (s > 0 || parts.length === 0) parts.push(`${s}s`);
  return parts.join(" ");
}

function simpleMarkdownToHtml(md: string): string {
  return md
    .replace(/^### (.*$)/gim, "<h3>$1</h3>")
    .replace(/^## (.*$)/gim, "<h2>$1</h2>")
    .replace(/^# (.*$)/gim, "<h1>$1</h1>")
    .replace(/\*\*(.*?)\*\*/gim, "<strong>$1</strong>")
    .replace(/\*(.*?)\*/gim, "<em>$1</em>")
    .replace(
      /`([^`]+)`/gim,
      '<code style="background:#1e293b;padding:2px 4px;border-radius:4px;color:#e2e8f0;font-family:monospace;font-size:12px;">$1</code>',
    )
    .replace(/\n/gim, "<br />");
}

function renderBlastRadiusSVG(
  graph?: GraphPayload,
  blastRadius?: BlastRadiusResponse,
): string {
  if (!graph || graph.nodes.length === 0) {
    return `<div style="color:#64748b;font-size:12px;">No graph data available.</div>`;
  }

  const width = 600;
  const height = 240;
  const cx = width / 2;
  const cy = height / 2;
  const radius = 80;
  const sourceId = blastRadius?.from ?? graph.nodes[0].id;
  const reachable = new Set(blastRadius?.reachable_node_ids ?? []);
  const positions = new Map<string, { x: number; y: number }>();
  const sourceNode =
    graph.nodes.find((n) => n.id === sourceId) ?? graph.nodes[0];
  positions.set(sourceNode.id, { x: cx, y: cy });

  const others = graph.nodes.filter((n) => n.id !== sourceNode.id);
  others.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / Math.max(others.length, 1);
    positions.set(node.id, {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    });
  });

  const nodeColor = (id: string) => {
    if (id === sourceNode.id) return "#34d399";
    if (reachable.has(id)) return "#f43f5e";
    return "#64748b";
  };

  let svg = `<svg width="100%" height="240" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" style="background:#0f172a;border-radius:8px;border:1px solid #1e293b;">`;

  for (const edge of graph.edges) {
    const s = positions.get(edge.source);
    const t = positions.get(edge.target);
    if (s && t) {
      svg += `<line x1="${s.x}" y1="${s.y}" x2="${t.x}" y2="${t.y}" stroke="#334155" stroke-width="1" />`;
    }
  }

  for (const node of graph.nodes) {
    const pos = positions.get(node.id);
    if (!pos) continue;
    svg += `<circle cx="${pos.x}" cy="${pos.y}" r="6" fill="${nodeColor(node.id)}" stroke="#0f172a" stroke-width="2" />`;
    svg += `<text x="${pos.x}" y="${pos.y + 18}" fill="#94a3b8" font-size="10" text-anchor="middle" font-family="sans-serif">${escapeHtml(node.label)}</text>`;
  }

  svg += `</svg>`;
  return svg;
}
