// sentinel scan CLI.  Runs all AST-engine detectors in-process against
// discovered lockfiles and emits a CycloneDX 1.5 SBOM.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/spf13/cobra"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/attestation"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/drift"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/maintainer"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/osv"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/parsers"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/registry"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/typosquat"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/vulndb"
)

var (
	scanPath string
	jsonOut  bool
	sbomPath string
	failOn   string
	noOSV    bool
)

func main() {
	root := &cobra.Command{
		Use:   "scan",
		Short: "Scan lockfiles for supply-chain issues",
		RunE:  runScan,
	}
	root.Flags().StringVar(&scanPath, "path", ".", "path to scan for lockfiles")
	root.Flags().BoolVar(&jsonOut, "json", false, "emit findings as JSON")
	root.Flags().StringVar(&sbomPath, "sbom", "", "write CycloneDX 1.5 SBOM to path")
	root.Flags().StringVar(&failOn, "fail-on", "HIGH", "exit 1 if any finding >= severity (LOW|MEDIUM|HIGH|CRITICAL)")
	root.Flags().BoolVar(&noOSV, "no-osv", false, "skip OSV vulnerability lookup")

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

type scanResult struct {
	Findings []finding `json:"findings"`
	SBOM     string    `json:"sbom_path,omitempty"`
}

type finding struct {
	Source   string `json:"source"`
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Details  string `json:"details,omitempty"`
	// Linkage ties a static capability to the kernel syscalls the runtime
	// agent attributes to this package and can kill — the cross-layer
	// signal no pre-install-only or runtime-only tool can emit.
	Linkage string `json:"linkage,omitempty"`
}

func runScan(cmd *cobra.Command, args []string) error {
	var allFindings []finding

	lockfiles, err := discoverLockfiles(scanPath)
	if err != nil {
		return err
	}
	if len(lockfiles) == 0 {
		log.Println("no lockfiles found")
	} else {
		log.Printf("found %d lockfile(s)", len(lockfiles))
	}

	var bom cyclonedx.BOM
	bom.BOMFormat = "CycloneDX"
	bom.SpecVersion = cyclonedx.SpecVersion1_5
	bom.Components = &[]cyclonedx.Component{}

	for _, lf := range lockfiles {
		data, err := os.ReadFile(lf)
		if err != nil {
			log.Printf("read %s: %v", lf, err)
			continue
		}
		tree, err := parsers.ParseByFilename(filepath.Base(lf), data)
		if err != nil {
			log.Printf("parse %s: %v", lf, err)
			continue
		}

		// Add components to SBOM with version-qualified BOMRef.
		for _, node := range tree.Nodes {
			bomRef := node.Name + "@" + node.Version
			c := cyclonedx.Component{
				BOMRef:  bomRef,
				Type:    cyclonedx.ComponentTypeLibrary,
				Name:    node.Name,
				Version: node.Version,
				Properties: &[]cyclonedx.Property{
					{Name: "ecosystem", Value: string(node.Ecosystem)},
					{Name: "direct", Value: fmt.Sprintf("%v", node.Direct)},
				},
			}
			*bom.Components = append(*bom.Components, c)
		}

		// OSV / vulndb
		if !noOSV {
			vc, err := vulndb.New(osv.New())
			if err != nil {
				log.Printf("vulndb init: %v", err)
			} else {
				vf, err := vc.ScanLockfile(tree)
				if err != nil {
					log.Printf("vulndb scan %s: %v", lf, err)
				} else {
					for _, v := range vf {
						allFindings = append(allFindings, finding{
							Source:   lf,
							Package:  v.Package,
							Version:  v.Version,
							Rule:     v.AdvisoryID,
							Severity: v.Severity,
						})
					}
				}
				vc.Close()
			}
		}

		// Typosquat
		for _, tf := range typosquat.ScanLockfile(tree) {
			allFindings = append(allFindings, finding{
				Source:   lf,
				Package:  tf.Package,
				Rule:     "typosquat",
				Severity: tf.Severity,
				Details:  fmt.Sprintf("suggested: %s (dist=%d)", tf.Suggested, tf.Distance),
			})
		}

		// Maintainer anomaly
		mc := maintainer.New()
		for _, node := range tree.Nodes {
			mf, err := mc.CheckNode(node)
			if err != nil {
				log.Printf("maintainer %s: %v", node.Key(), err)
				continue
			}
			for _, a := range mf {
				allFindings = append(allFindings, finding{
					Source:   lf,
					Package:  a.Package,
					Version:  a.Version,
					Rule:     a.Rule,
					Severity: a.Severity,
					Details:  a.Details,
				})
			}
		}

		// Drift — best-effort for direct dependencies, diffed against the
		// immediately-prior published version. Severity reflects the added
		// capability (egress/spawn/eval gate at HIGH), and each finding
		// carries the runtime-syscall linkage.
		df, _ := registry.NewFetcher("")
		for _, node := range tree.Nodes {
			if !node.Direct {
				continue
			}
			if node.Ecosystem != deptree.EcosystemPyPI && node.Ecosystem != deptree.EcosystemNPM {
				continue
			}
			if df == nil {
				break
			}
			prev, err := df.PreviousVersion(context.Background(), node)
			if err != nil {
				log.Printf("drift baseline %s: %v", node.Key(), err)
				continue
			}
			if prev == "" {
				continue // first release — nothing to diff against
			}
			deltas, err := drift.Drift(string(node.Ecosystem), node.Name, prev, node.Version)
			if err != nil {
				log.Printf("drift %s: %v", node.Key(), err)
				continue
			}
			for _, d := range deltas {
				if d.AddedIn == "" {
					continue // only newly-added capabilities are a forward risk
				}
				cap := capabilities.Capability(d.Capability)
				allFindings = append(allFindings, finding{
					Source:   lf,
					Package:  node.Name,
					Version:  node.Version,
					Rule:     "capability-drift",
					Severity: capabilities.DriftSeverity(cap),
					Details:  fmt.Sprintf("added %s vs %s", d.Capability, prev),
					Linkage:  capabilities.RuntimeLinkage(cap),
				})
			}
		}

		// Sigstore attestation — best-effort when integrity hash is present.
		ac := attestation.New()
		for _, node := range tree.Nodes {
			if node.IntegrityHash == "" {
				continue
			}
			af, err := ac.Check(node.IntegrityHash, "", "")
			if err != nil {
				log.Printf("attestation %s: %v", node.Key(), err)
				continue
			}
			for _, a := range af {
				allFindings = append(allFindings, finding{
					Source:   lf,
					Package:  node.Name,
					Version:  node.Version,
					Rule:     a.Rule,
					Severity: a.Severity,
					Details:  a.Details,
				})
			}
		}
	}

	// Add vulnerabilities to SBOM.
	bom.Vulnerabilities = &[]cyclonedx.Vulnerability{}
	for _, f := range allFindings {
		v := cyclonedx.Vulnerability{
			ID: f.Rule,
			Source: &cyclonedx.Source{
				Name: f.Source,
			},
			Ratings: &[]cyclonedx.VulnerabilityRating{
				{Severity: cyclonedx.Severity(f.Severity)},
			},
		}
		if f.Package != "" {
			v.Affects = &[]cyclonedx.Affects{
				{Ref: f.Package + "@" + f.Version},
			}
		}
		*bom.Vulnerabilities = append(*bom.Vulnerabilities, v)
	}

	// Write SBOM.
	if sbomPath != "" {
		f, err := os.Create(sbomPath)
		if err != nil {
			return fmt.Errorf("create sbom: %w", err)
		}
		enc := cyclonedx.NewBOMEncoder(f, cyclonedx.BOMFileFormatJSON)
		if err := enc.Encode(&bom); err != nil {
			f.Close()
			return fmt.Errorf("encode sbom: %w", err)
		}
		f.Close()
		log.Printf("SBOM written to %s", sbomPath)
	}

	// Output findings.
	if jsonOut {
		out, _ := json.MarshalIndent(scanResult{
			Findings: allFindings,
			SBOM:     sbomPath,
		}, "", "  ")
		fmt.Println(string(out))
	} else {
		for _, f := range allFindings {
			fmt.Printf("[%s] %s %s@%s: %s\n", f.Severity, f.Source, f.Package, f.Version, f.Rule)
			if f.Linkage != "" {
				fmt.Printf("        ↳ %s\n", f.Linkage)
			}
		}
		fmt.Printf("\n%d finding(s)\n", len(allFindings))
	}

	// Gate.
	if shouldFail(allFindings, failOn) {
		return fmt.Errorf("gate failed: finding >= %s", failOn)
	}
	return nil
}

func discoverLockfiles(root string) ([]string, error) {
	var out []string
	known := map[string]bool{
		"uv.lock": true, "poetry.lock": true,
		"requirements.txt": true, "requirements.in": true,
		"package-lock.json": true, "pnpm-lock.yaml": true,
		"pnpm-lock.yml": true, "yarn.lock": true,
		"go.mod": true, "go.sum": true,
		"pom.xml": true, "cargo.lock": true,
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "vendor" || base == ".cco" {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if known[name] {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

func shouldFail(findings []finding, threshold string) bool {
	order := map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
	thr, ok := order[strings.ToUpper(threshold)]
	if !ok {
		thr = 3 // default HIGH
	}
	for _, f := range findings {
		sev, ok := order[strings.ToUpper(f.Severity)]
		if ok && sev >= thr {
			return true
		}
	}
	return false
}
