"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { patchPackageJson, patchRequirementsTxt, patchPyProjectToml, applyPatch } = require("./patch");

test("patchPackageJson replaces in dependencies preserving caret", () => {
  const input = JSON.stringify({
    name: "myapp",
    version: "1.0.0",
    dependencies: { "left-pad": "^9.9.9", "other": "^1.0.0" },
    devDependencies: { "left-pad": "9.9.9" },
  });
  const out = patchPackageJson(input, { offending_package: "left-pad", safe_version: "1.3.0" });
  const parsed = JSON.parse(out);
  assert.equal(parsed.dependencies["left-pad"], "^1.3.0");
  assert.equal(parsed.devDependencies["left-pad"], "1.3.0");
  assert.equal(parsed.dependencies.other, "^1.0.0");
});

test("patchPackageJson throws if package absent", () => {
  const input = JSON.stringify({ dependencies: { foo: "1" } });
  assert.throws(() => patchPackageJson(input, { offending_package: "bar", safe_version: "2" }));
});

test("patchRequirementsTxt rewrites version specifier", () => {
  const input = `# header
requests>=2.0.0
urllib3==1.26.0
flask  ==  3.0.0
`;
  const out = patchRequirementsTxt(input, { offending_package: "urllib3", safe_version: "2.0.7" });
  assert.match(out, /^urllib3==2\.0\.7/m);
  assert.match(out, /^requests>=2\.0\.0/m);
});

test("patchRequirementsTxt is PEP 503 normalisation tolerant", () => {
  const out = patchRequirementsTxt("Python_Dotenv==1.0.0\n", { offending_package: "python-dotenv", safe_version: "1.1.0" });
  assert.match(out, /Python_Dotenv==1\.1\.0/);
});

test("patchPyProjectToml replaces inline string version", () => {
  const input = `
[project]
name = "myapp"
[tool.poetry.dependencies]
requests = "^2.30.0"
flask = "^3.0.0"
`;
  const out = patchPyProjectToml(input, { offending_package: "requests", safe_version: "2.31.0" });
  assert.match(out, /requests = "==2\.31\.0"/);
  assert.match(out, /flask = "\^3\.0\.0"/);
});

test("applyPatch dispatches by manifest filename", () => {
  const out = applyPatch({
    ecosystem: "npm",
    manifest_path: "package.json",
    manifest_content: JSON.stringify({ dependencies: { left: "1" } }),
    offending_package: "left",
    safe_version: "2",
  });
  assert.equal(out.path, "package.json");
  assert.match(out.content, /"left": "2"/);
});

test("applyPatch rejects unknown manifest", () => {
  assert.throws(() =>
    applyPatch({
      ecosystem: "npm",
      manifest_path: "Cargo.toml",
      manifest_content: "",
      offending_package: "x",
      safe_version: "1",
    }),
  );
});
