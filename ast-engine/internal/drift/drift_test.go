package drift

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func unpackTarGz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		target := filepath.Join(dst, hdr.Name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.Create(target)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
}

func TestCapabilityDelta(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	if err := unpackTarGz("testdata/pkg-v1.tgz", dir1); err != nil {
		t.Fatalf("unpack v1: %v", err)
	}
	if err := unpackTarGz("testdata/pkg-v2.tgz", dir2); err != nil {
		t.Fatalf("unpack v2: %v", err)
	}

	fromNode := deptree.Node{
		Ecosystem: deptree.EcosystemPyPI,
		Name:      "testpkg",
		Version:   "1.0.0",
	}
	toNode := deptree.Node{
		Ecosystem: deptree.EcosystemPyPI,
		Name:      "testpkg",
		Version:   "2.0.0",
	}

	deltas, err := diffCapabilities(fromNode, dir1, toNode, dir2)
	if err != nil {
		t.Fatalf("diffCapabilities: %v", err)
	}

	if len(deltas) != 1 {
		t.Fatalf("expected 1 delta, got %d: %+v", len(deltas), deltas)
	}
	if deltas[0].Capability != string(capabilities.NetworkEgress) {
		t.Fatalf("expected NetworkEgress, got %s", deltas[0].Capability)
	}
	if deltas[0].AddedIn != "2.0.0" {
		t.Fatalf("expected AddedIn=2.0.0, got %s", deltas[0].AddedIn)
	}
	if deltas[0].RemovedIn != "" {
		t.Fatalf("expected RemovedIn empty, got %s", deltas[0].RemovedIn)
	}
}
