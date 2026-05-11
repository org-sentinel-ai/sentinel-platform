// Safe-Pin Bot — Express service that converts Sentinel alerts into
// minimal GitHub pull requests pinning the offending package to a
// known-safe version.
//
// Auth model: GitHub App.  Private key + app id come from env.  The
// service is stateful only in-memory (PR tracker); for production this
// would persist to the control-plane's Postgres.

"use strict";

const express = require("express");

const { renderTitle, renderBody } = require("./render");
const { applyPatch } = require("./patch");
const { octokitForRepo, findManifest, openSafePinPR, getPRState } = require("./github");

const app = express();
app.use(express.json({ limit: "256kb" }));

// In-memory ledger of alert_id -> {owner, repo, prNumber}.
// Survives the process lifetime only; sufficient for the dev stack.
const prLedger = new Map();

app.get("/health", (req, res) => res.json({ status: "ok" }));

/**
 * POST /v1/safe-pin
 *
 * Body schema:
 *   {
 *     repo: "owner/name",
 *     ecosystem: "npm" | "pypi",
 *     offending_package: "evil-pkg",
 *     offending_version: "1.0.0",
 *     safe_version: "0.9.5",
 *     alert_id: "alert-123",
 *     alert_summary?: "...",
 *     capability_drift?: ["NETWORK_EGRESS", ...],
 *     sigstore_attestation_url?: "https://...",
 *     dashboard_url?: "https://..."
 *   }
 */
app.post("/v1/safe-pin", async (req, res) => {
  const body = req.body || {};
  const required = ["repo", "ecosystem", "offending_package", "offending_version", "safe_version", "alert_id"];
  const missing = required.filter((k) => !body[k]);
  if (missing.length) {
    return res.status(400).json({ error: `missing required fields: ${missing.join(", ")}` });
  }
  const [owner, repo] = body.repo.split("/");
  if (!owner || !repo) {
    return res.status(400).json({ error: "repo must be owner/name" });
  }

  try {
    const octokit = await octokitForRepo({ owner, repo });

    // Resolve default branch.
    const repoMeta = await octokit.repos.get({ owner, repo });
    const defaultBranch = repoMeta.data.default_branch;

    const manifest = await findManifest(octokit, { owner, repo, defaultBranch, ecosystem: body.ecosystem });
    if (!manifest) {
      return res.status(404).json({ error: "no supported manifest found in default branch" });
    }

    const patched = applyPatch({
      ecosystem: body.ecosystem,
      manifest_path: manifest.path,
      manifest_content: manifest.content,
      offending_package: body.offending_package,
      safe_version: body.safe_version,
    });

    const branchName = `sentinel/safe-pin/${body.alert_id}`;
    const title = renderTitle({
      offending_package: body.offending_package,
      offending_version: body.offending_version,
      safe_version: body.safe_version,
    });
    const prBody = renderBody({
      alert_id: body.alert_id,
      ecosystem: body.ecosystem,
      offending_package: body.offending_package,
      offending_version: body.offending_version,
      safe_version: body.safe_version,
      capability_drift: body.capability_drift,
      sigstore_attestation_url: body.sigstore_attestation_url,
      alert_summary: body.alert_summary,
      dashboard_url: body.dashboard_url,
    });

    const pr = await openSafePinPR(octokit, {
      owner, repo, defaultBranch, branchName,
      manifestPath: patched.path,
      newContent: patched.content,
      manifestSha: manifest.sha,
      title,
      body: prBody,
      commitMessage: title,
    });

    prLedger.set(body.alert_id, { owner, repo, prNumber: pr.number, url: pr.html_url });
    res.json({ alert_id: body.alert_id, pr_number: pr.number, pr_url: pr.html_url });
  } catch (e) {
    console.error("safe-pin failed:", e);
    res.status(500).json({ error: e.message });
  }
});

/**
 * GET /v1/pr-status?alert_id=...
 */
app.get("/v1/pr-status", async (req, res) => {
  const alertId = req.query.alert_id;
  if (!alertId) return res.status(400).json({ error: "alert_id required" });
  const entry = prLedger.get(alertId);
  if (!entry) return res.status(404).json({ error: "no PR for that alert" });
  try {
    const octokit = await octokitForRepo({ owner: entry.owner, repo: entry.repo });
    const state = await getPRState(octokit, {
      owner: entry.owner, repo: entry.repo, prNumber: entry.prNumber,
    });
    res.json({ alert_id: alertId, pr_url: entry.url, state });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Optional GitHub webhook listener; today we only ack so we can be
// configured as a real GitHub App without throwing 404s.
app.post("/webhook", (req, res) => {
  console.log("github webhook event:", req.headers["x-github-event"]);
  res.json({ status: "ok" });
});

const PORT = process.env.PORT || 3002;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Safe-Pin Bot listening on :${PORT}`));
}

module.exports = { app, prLedger };
