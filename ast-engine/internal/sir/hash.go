package sir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// hashNode returns a deterministic short ID for a node.
func hashNode(kind NodeKind, props map[string]interface{}) string {
	h := sha256.New()
	h.Write([]byte(kind))
	if props != nil {
		data, _ := json.Marshal(props)
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// hashEdge returns a deterministic short ID for an edge.
func hashEdge(kind EdgeKind, src, tgt string, props map[string]interface{}) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", kind, src, tgt)
	if props != nil {
		data, _ := json.Marshal(props)
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// PackageHash returns a Merkle-like root hash of a directory tree.
// File hashes are sorted before concatenation so that the root is
// content-addressed and unaffected by file ordering or renaming.
func PackageHash(dir string) (string, map[string]string, error) {
	hashes := make(map[string]string)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		sum := sha256.Sum256(data)
		hashes[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		return "", nil, err
	}

	sorted := make([]string, 0, len(hashes))
	for _, h := range hashes {
		sorted = append(sorted, h)
	}
	sort.Strings(sorted)

	var sb strings.Builder
	for _, h := range sorted {
		sb.WriteString(h)
	}
	root := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(root[:]), hashes, nil
}
