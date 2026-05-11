// Manifest-patching helpers.  Each function takes the current content
// of a manifest file plus the offending+safe versions and returns the
// modified content.  Lockfile regeneration is delegated to CI on the
// target repo (we keep the diff minimal).
"use strict";

const path = require("path");

/**
 * Identify the right manifest filename for a given ecosystem.
 */
function manifestFilename(ecosystem) {
  switch (ecosystem) {
    case "pypi":
      return "pyproject.toml"; // fall through to requirements.txt if missing
    case "npm":
      return "package.json";
    default:
      throw new Error(`unsupported ecosystem: ${ecosystem}`);
  }
}

/**
 * Replace a pin in a package.json (npm) manifest.  Updates dependencies,
 * devDependencies, optionalDependencies, and peerDependencies that
 * reference the offending package.
 *
 * Preserves the user's caret/tilde prefix when present; otherwise pins
 * to the exact safe_version.
 */
function patchPackageJson(content, { offending_package, safe_version }) {
  const manifest = JSON.parse(content);
  const sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  let touched = false;
  for (const section of sections) {
    if (!manifest[section] || !manifest[section][offending_package]) continue;
    const existing = manifest[section][offending_package];
    const prefix = existing.match(/^[~^]/)?.[0] ?? "";
    manifest[section][offending_package] = `${prefix}${safe_version}`;
    touched = true;
  }
  if (!touched) {
    throw new Error(`package ${offending_package} not found in any *dependencies block`);
  }
  return JSON.stringify(manifest, null, 2) + "\n";
}

/**
 * Replace a pin in a requirements.txt file.  Matches lines beginning
 * with `name==`, `name>=`, etc. and rewrites the version specifier to
 * `==<safe_version>`.  Comments + other lines are preserved as-is.
 */
function patchRequirementsTxt(content, { offending_package, safe_version }) {
  const lines = content.split("\n");
  let touched = false;
  const out = lines.map((line) => {
    const m = line.match(/^(\s*)([A-Za-z0-9._-]+)\s*([<>=!~]=?|==)\s*([^;\s#\\]+)(.*)$/);
    if (!m) return line;
    const [, indent, name, , , trailer] = m;
    if (normalisePep503(name) !== normalisePep503(offending_package)) return line;
    touched = true;
    return `${indent}${name}==${safe_version}${trailer ?? ""}`;
  });
  if (!touched) {
    throw new Error(`package ${offending_package} not found in requirements.txt`);
  }
  return out.join("\n");
}

/**
 * Replace a pin in pyproject.toml.  We deliberately operate textually
 * (rather than parsing TOML) because we want to preserve formatting +
 * comments verbatim.  The bot only touches the right-hand side of the
 * matching key.
 */
function patchPyProjectToml(content, { offending_package, safe_version }) {
  const escaped = offending_package.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Match  `name = "==1.2.3"` or `name = "^1.2.3"` etc.
  const reInline = new RegExp(`(^\\s*${escaped}\\s*=\\s*)"([^"]+)"`, "m");
  if (reInline.test(content)) {
    return content.replace(reInline, `$1"==${safe_version}"`);
  }
  // PEP 621 form:  "name>=1.0,<2.0"  inside a TOML array.
  const reArray = new RegExp(`"(${escaped})(?:[<>=!~]=?[^"]*)?"`);
  if (reArray.test(content)) {
    return content.replace(reArray, `"$1==${safe_version}"`);
  }
  throw new Error(`package ${offending_package} not found in pyproject.toml`);
}

function normalisePep503(name) {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

/**
 * Top-level entry point used by the route handler.  Returns
 * `{path, content}` describing the file to commit.  The caller is
 * responsible for fetching the original content + branch creation.
 */
function applyPatch({ ecosystem, manifest_path, manifest_content, offending_package, safe_version }) {
  const name = path.basename(manifest_path).toLowerCase();
  switch (name) {
    case "package.json":
      return { path: manifest_path, content: patchPackageJson(manifest_content, { offending_package, safe_version }) };
    case "requirements.txt":
      return { path: manifest_path, content: patchRequirementsTxt(manifest_content, { offending_package, safe_version }) };
    case "pyproject.toml":
      return { path: manifest_path, content: patchPyProjectToml(manifest_content, { offending_package, safe_version }) };
    default:
      throw new Error(`unsupported manifest: ${manifest_path} (ecosystem=${ecosystem})`);
  }
}

module.exports = {
  manifestFilename,
  patchPackageJson,
  patchRequirementsTxt,
  patchPyProjectToml,
  applyPatch,
};
