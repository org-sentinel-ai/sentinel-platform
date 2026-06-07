package drift

import (
	"context"
	"fmt"
	"sort"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/registry"
)

// CapabilityDelta describes a capability that changed between two versions.
type CapabilityDelta struct {
	Capability string
	AddedIn    string
	RemovedIn  string
}

// Drift fetches two versions of a package, classifies their capabilities,
// and returns the symmetric difference as a list of deltas.
func Drift(pkgEcosystem, name, fromVersion, toVersion string) ([]CapabilityDelta, error) {
	eco := deptree.Ecosystem(pkgEcosystem)
	if eco != deptree.EcosystemPyPI && eco != deptree.EcosystemNPM {
		return nil, fmt.Errorf("unsupported ecosystem: %s", pkgEcosystem)
	}

	fetcher, err := registry.NewFetcher("")
	if err != nil {
		return nil, err
	}

	fromNode := deptree.Node{Ecosystem: eco, Name: name, Version: fromVersion}
	toNode := deptree.Node{Ecosystem: eco, Name: name, Version: toVersion}

	fromDir, err := fetcher.Fetch(context.Background(), fromNode)
	if err != nil {
		return nil, fmt.Errorf("fetch %s@%s: %w", name, fromVersion, err)
	}
	toDir, err := fetcher.Fetch(context.Background(), toNode)
	if err != nil {
		return nil, fmt.Errorf("fetch %s@%s: %w", name, toVersion, err)
	}

	return diffCapabilities(fromNode, fromDir, toNode, toDir)
}

func diffCapabilities(fromNode deptree.Node, fromDir string, toNode deptree.Node, toDir string) ([]CapabilityDelta, error) {
	c := capabilities.NewClassifier()

	fromCaps, err := c.Scan(fromNode, fromDir)
	if err != nil {
		return nil, err
	}
	toCaps, err := c.Scan(toNode, toDir)
	if err != nil {
		return nil, err
	}

	var deltas []CapabilityDelta

	for cap := range toCaps {
		if toCaps[cap] && !fromCaps[cap] {
			deltas = append(deltas, CapabilityDelta{
				Capability: string(cap),
				AddedIn:    toNode.Version,
				RemovedIn:  "",
			})
		}
	}

	for cap := range fromCaps {
		if fromCaps[cap] && !toCaps[cap] {
			deltas = append(deltas, CapabilityDelta{
				Capability: string(cap),
				AddedIn:    "",
				RemovedIn:  toNode.Version,
			})
		}
	}

	sort.Slice(deltas, func(i, j int) bool {
		return deltas[i].Capability < deltas[j].Capability
	})

	return deltas, nil
}
