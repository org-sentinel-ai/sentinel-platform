package parsers

import (
	"strings"
	"testing"
)

func TestPackageLockJSONv7Parser(t *testing.T) {
	content := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "myapp",
      "version": "1.0.0",
      "dependencies": {"express": "^4.0.0"}
    },
    "node_modules/express": {
      "name": "express",
      "version": "4.19.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.19.2.tgz",
      "integrity": "sha512-deadbeef",
      "dependencies": {"accepts": "~1.3.8"}
    },
    "node_modules/accepts": {
      "name": "accepts",
      "version": "1.3.8",
      "resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz",
      "integrity": "sha512-cafef00d"
    }
  }
}`)
	tree, err := PackageLockJSONParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes (excluding root), got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
	foundEdge := false
	for _, e := range tree.Edges {
		if strings.Contains(e.Parent, "express") && strings.Contains(e.Child, "accepts") {
			foundEdge = true
		}
	}
	if !foundEdge {
		t.Fatalf("expected express -> accepts edge")
	}
}

func TestPnpmLockParser(t *testing.T) {
	content := []byte(`lockfileVersion: '6.0'
packages:
  /express@4.19.2:
    resolution:
      integrity: sha512-deadbeef
      tarball: https://example.invalid/express.tgz
    dependencies:
      accepts: 1.3.8
  /accepts@1.3.8:
    resolution:
      integrity: sha512-cafef00d
`)
	tree, err := PnpmLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
}

func TestPnpmLockParserV6Format(t *testing.T) {
	content := []byte(`lockfileVersion: '7.0'
packages:
  express@4.19.2:
    resolution:
      integrity: sha512-deadbeef
  '@types/node@20.0.0':
    resolution:
      integrity: sha512-types
`)
	tree, err := PnpmLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
	gotScoped := false
	for _, n := range tree.Nodes {
		if n.Name == "@types/node" && n.Version == "20.0.0" {
			gotScoped = true
		}
	}
	if !gotScoped {
		t.Fatalf("expected scoped package parsed, got %+v", tree.Nodes)
	}
}

func TestYarnClassicParser(t *testing.T) {
	content := []byte(`# yarn lockfile v1

accepts@~1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz#0bf0be125b67014adcb0b0921e62db7bffe16b2e"
  integrity sha512-cafef00d

express@^4.0.0:
  version "4.19.2"
  resolved "https://registry.yarnpkg.com/express/-/express-4.19.2.tgz"
  integrity sha512-deadbeef
`)
	tree, err := YarnLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(tree.Nodes))
	}
}

func TestYarnBerryParser(t *testing.T) {
	content := []byte(`__metadata:
  version: 6
  cacheKey: 10

"accepts@npm:^1.3.8":
  version: 1.3.8
  resolution: "accepts@npm:1.3.8"
  checksum: cafef00d

"express@npm:^4.0.0":
  version: 4.19.2
  resolution: "express@npm:4.19.2"
  checksum: deadbeef
`)
	tree, err := YarnLockParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
}
