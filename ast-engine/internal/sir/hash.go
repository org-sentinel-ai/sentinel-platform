package sir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
