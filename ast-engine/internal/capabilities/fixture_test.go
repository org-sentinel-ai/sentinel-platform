package capabilities

import (
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestScanFixturePythonNetwork(t *testing.T) {
	dir, _ := filepath.Abs("../../testdata/python-network")
	c := NewClassifier()
	caps, err := c.Scan(deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "fixture-py", Version: "0"}, dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !caps[NetworkEgress] || !caps[EnvRead] {
		t.Fatalf("expected NetworkEgress+EnvRead, got %+v", caps)
	}
}

func TestScanFixtureNodeExec(t *testing.T) {
	dir, _ := filepath.Abs("../../testdata/node-exec")
	c := NewClassifier()
	caps, err := c.Scan(deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "fixture-js", Version: "0"}, dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !caps[ProcessSpawn] || !caps[DynamicEval] {
		t.Fatalf("expected ProcessSpawn+DynamicEval, got %+v", caps)
	}
}
