"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { renderTitle, renderBody } = require("./render");

test("renderTitle is under 70 chars for typical inputs", () => {
  const title = renderTitle({
    offending_package: "evil-pkg",
    offending_version: "1.0.0",
    safe_version: "0.9.5",
  });
  assert.ok(title.startsWith("Safe-Pin:"));
  assert.ok(title.length < 70, `title too long: ${title.length}`);
});

test("renderBody embeds alert id, capability drift, and checklist", () => {
  const body = renderBody({
    alert_id: "alrt-42",
    ecosystem: "npm",
    offending_package: "left-pad",
    offending_version: "9.9.9",
    safe_version: "1.3.0",
    capability_drift: ["NETWORK_EGRESS", "PROCESS_SPAWN"],
    sigstore_attestation_url: "https://sigstore.example.invalid/attest",
    alert_summary: "Outbound connection to 192.0.2.10:80",
    dashboard_url: "http://localhost:3000/alerts/alrt-42",
  });
  assert.match(body, /alrt-42/);
  assert.match(body, /NETWORK_EGRESS/);
  assert.match(body, /PROCESS_SPAWN/);
  assert.match(body, /Maintainer checklist/);
  assert.match(body, /sigstore\.example\.invalid/);
  assert.match(body, /192\.0\.2\.10/);
});

test("renderBody handles missing optionals gracefully", () => {
  const body = renderBody({
    alert_id: "alrt-1",
    ecosystem: "pypi",
    offending_package: "fooz",
    offending_version: "0.1",
    safe_version: "0.2",
  });
  assert.match(body, /mocked/);
  assert.match(body, /n\/a/);
});
