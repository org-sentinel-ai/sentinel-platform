package parsers

import (
	"strings"
	"testing"
)

func TestUvLockParser(t *testing.T) {
	content := []byte(`
version = 1
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/packages/requests-2.31.0.whl", hash = "sha256:deadbeef" }]

[[package.dependencies]]
name = "urllib3"

[[package]]
name = "urllib3"
version = "2.0.7"
wheels = [{ url = "https://files.pythonhosted.org/packages/urllib3-2.0.7.whl", hash = "sha256:cafef00d" }]
`)
	tree, err := UvLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(tree.Nodes))
	}
	if tree.Nodes[0].IntegrityHash == "" {
		t.Fatalf("expected integrity hash on first node")
	}
	if len(tree.Edges) != 1 || !strings.Contains(tree.Edges[0].Child, "urllib3") {
		t.Fatalf("expected one edge requests -> urllib3, got %+v", tree.Edges)
	}
}

func TestPoetryLockParser(t *testing.T) {
	content := []byte(`
[[package]]
name = "requests"
version = "2.31.0"
files = [
    { file = "requests-2.31.0.tar.gz", hash = "sha256:abc" },
]
dependencies = { urllib3 = ">=1.21.1,<3" }

[[package]]
name = "urllib3"
version = "2.0.7"
`)
	tree, err := PoetryLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(tree.Nodes))
	}
}

func TestRequirementsParser(t *testing.T) {
	content := []byte(`
# top-of-file comment
requests==2.31.0 \
    --hash=sha256:deadbeef
urllib3==2.0.7
flask==3.0.0 ; python_version >= "3.8"

# pip-tools header
-r other-requirements.txt
`)
	tree, err := RequirementsParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
	gotHash := ""
	for _, n := range tree.Nodes {
		if n.Name == "requests" {
			gotHash = n.IntegrityHash
		}
	}
	if !strings.Contains(gotHash, "deadbeef") {
		t.Fatalf("expected hash captured for requests, got %q", gotHash)
	}
}
