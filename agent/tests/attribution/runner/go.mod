// Standalone module for the polyglot attribution benchmark harness
// (SEN-45).  It is intentionally NOT part of the root go.mod workspace:
// the harness ships inside agent/tests/ alongside Rust fixtures and must
// build/vet on its own without dragging in the control-plane graph.
module github.com/sentinel-ai/sentinel/agent/tests/attribution/runner

go 1.23

require gopkg.in/yaml.v3 v3.0.1
