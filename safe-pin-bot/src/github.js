// Thin wrapper around Octokit that hides the App-auth + installation
// dance.  All higher-level functions take an `{owner, repo}` pair and
// return promises; the underlying Octokit instance is cached per
// installation.
"use strict";

const { Octokit } = require("@octokit/rest");
const { createAppAuth } = require("@octokit/auth-app");

const installations = new Map();

/**
 * Returns an Octokit instance authenticated as the GitHub App
 * installation that owns the target repo.  Reuses cached clients to
 * avoid re-minting tokens on every request.
 */
async function octokitForRepo({ owner, repo }) {
  const cacheKey = `${owner}/${repo}`;
  if (installations.has(cacheKey)) return installations.get(cacheKey);

  const appId = process.env.GH_APP_ID;
  const privateKey = process.env.GH_APP_PRIVATE_KEY;
  if (!appId || !privateKey) {
    throw new Error("GH_APP_ID and GH_APP_PRIVATE_KEY must be set");
  }

  // First mint an app-level token to discover the installation id.
  const appOctokit = new Octokit({
    authStrategy: createAppAuth,
    auth: { appId, privateKey: privateKey.replace(/\\n/g, "\n") },
  });
  const { data } = await appOctokit.request(
    "GET /repos/{owner}/{repo}/installation",
    { owner, repo },
  );
  const installationId = data.id;

  const client = new Octokit({
    authStrategy: createAppAuth,
    auth: {
      appId,
      privateKey: privateKey.replace(/\\n/g, "\n"),
      installationId,
    },
  });
  installations.set(cacheKey, client);
  return client;
}

/**
 * Find a candidate manifest file in the default branch of the target
 * repo.  Returns the first match from a known list, or null.
 */
async function findManifest(octokit, { owner, repo, defaultBranch, ecosystem }) {
  const candidates = {
    npm: ["package.json"],
    pypi: ["pyproject.toml", "requirements.txt"],
  }[ecosystem];
  if (!candidates) throw new Error(`unsupported ecosystem: ${ecosystem}`);

  for (const path of candidates) {
    try {
      const { data } = await octokit.repos.getContent({ owner, repo, path, ref: defaultBranch });
      if (data && data.content) {
        return {
          path,
          content: Buffer.from(data.content, data.encoding || "base64").toString("utf-8"),
          sha: data.sha,
        };
      }
    } catch (e) {
      if (e.status !== 404) throw e;
    }
  }
  return null;
}

/**
 * Create a branch + commit + PR in a single helper.  Returns the PR URL.
 */
async function openSafePinPR(octokit, {
  owner,
  repo,
  defaultBranch,
  branchName,
  manifestPath,
  newContent,
  manifestSha,
  title,
  body,
  commitMessage,
}) {
  // 1. Get the SHA of the default branch.
  const ref = await octokit.git.getRef({
    owner, repo, ref: `heads/${defaultBranch}`,
  });
  const baseSha = ref.data.object.sha;

  // 2. Create the branch (idempotent: ignore "already exists").
  try {
    await octokit.git.createRef({
      owner, repo, ref: `refs/heads/${branchName}`, sha: baseSha,
    });
  } catch (e) {
    if (e.status !== 422) throw e; // 422 == ref exists
  }

  // 3. Commit the new manifest content directly on the branch.
  await octokit.repos.createOrUpdateFileContents({
    owner,
    repo,
    path: manifestPath,
    message: commitMessage,
    content: Buffer.from(newContent, "utf-8").toString("base64"),
    branch: branchName,
    sha: manifestSha,
  });

  // 4. Open the PR.
  const pr = await octokit.pulls.create({
    owner, repo, head: branchName, base: defaultBranch, title, body,
  });
  return pr.data;
}

/**
 * Return the current state ('open' | 'closed' | 'merged') of a PR.
 */
async function getPRState(octokit, { owner, repo, prNumber }) {
  const { data } = await octokit.pulls.get({ owner, repo, pull_number: prNumber });
  if (data.merged) return "merged";
  return data.state;
}

module.exports = { octokitForRepo, findManifest, openSafePinPR, getPRState };
