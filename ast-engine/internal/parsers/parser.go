// Package parsers provides lockfile parsers for Sentinel's
// supported ecosystems (PyPI, NPM).  Every parser returns a normalised
// deptree.DepTree so downstream consumers (capability classifier,
// safe-pin bot) can be ecosystem-agnostic.
package parsers

import (
	"fmt"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// Parser is the interface every lockfile parser implements.
type Parser interface {
	// Name returns a human-friendly identifier ("uv.lock", "pnpm-lock.yaml").
	Name() string
	// Parse consumes raw lockfile bytes and emits a normalised deptree.
	Parse(content []byte) (*deptree.DepTree, error)
}

// ParseByFilename dispatches to the right parser based on the lockfile
// filename.  Returns an error if the filename is not recognised.
func ParseByFilename(filename string, content []byte) (*deptree.DepTree, error) {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, "uv.lock"):
		return (&UvLockParser{}).Parse(content)
	case strings.HasSuffix(lower, "poetry.lock"):
		return (&PoetryLockParser{}).Parse(content)
	case strings.HasSuffix(lower, "requirements.txt"),
		strings.HasSuffix(lower, "requirements.in"):
		return (&RequirementsParser{}).Parse(content)
	case strings.HasSuffix(lower, "package-lock.json"):
		return (&PackageLockJSONParser{}).Parse(content)
	case strings.HasSuffix(lower, "pnpm-lock.yaml"),
		strings.HasSuffix(lower, "pnpm-lock.yml"):
		return (&PnpmLockParser{}).Parse(content)
	case strings.HasSuffix(lower, "yarn.lock"):
		return (&YarnLockParser{}).Parse(content)
	}
	return nil, fmt.Errorf("unsupported lockfile: %s", filename)
}
