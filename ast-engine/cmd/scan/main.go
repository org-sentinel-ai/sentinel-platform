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
	"sort"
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
	"github.com/sentinel-ai/sentinel/ast-engine/internal/sir"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/typosquat"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/vulndb"
)

var (
	scanPath        string
	jsonOut         bool
	sbomPath        string
	failOn          string
	noOSV           bool
	commentPath     string
	checkDivergence bool
)

// sevOrder ranks severities for gating and comment sorting.
var sevOrder = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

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
	root.Flags().StringVar(&commentPath, "comment", "", "write a GitHub-flavored markdown PR comment to path")
	root.Flags().BoolVar(&checkDivergence, "check-divergence", false, "compare published artifacts to their git tag (xz-utils shape); network-heavy")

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

		// Structural divergence — opt-in (network-heavy): fetch the upstream
		// git tag and compare it to the published artifact. Catches the
		// xz-utils shape (payload in the tarball, absent from the tag) that a
		// registry-trusting scanner cannot see.
		if checkDivergence {
			if df, _ := registry.NewFetcher(""); df != nil {
				for _, node := range tree.Nodes {
					if !node.Direct {
						continue
					}
					if node.Ecosystem != deptree.EcosystemPyPI && node.Ecosystem != deptree.EcosystemNPM {
						continue
					}
					f := divergenceFinding(df, lf, node)
					if f != nil {
						allFindings = append(allFindings, *f)
					}
				}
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

	// PR comment.
	if commentPath != "" {
		if err := os.WriteFile(commentPath, []byte(renderComment(allFindings, failOn)), 0o644); err != nil {
			return fmt.Errorf("write comment: %w", err)
		}
		log.Printf("PR comment written to %s", commentPath)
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

// divergenceFinding resolves a package's upstream git tag, compares it to the
// published artifact, and returns a finding when the trees structurally
// diverge above the alert threshold. Best-effort: any resolution failure
// (no repo metadata, no matching tag, fetch error) yields nil, not an error.
func divergenceFinding(df *registry.Fetcher, lf string, node deptree.Node) *finding {
	ctx := context.Background()
	repoURL, err := df.RepoURL(ctx, node)
	if err != nil || repoURL == "" {
		if err != nil {
			log.Printf("divergence repo %s: %v", node.Key(), err)
		}
		return nil
	}
	gitDir, err := df.FetchGitTag(ctx, node, repoURL)
	if err != nil || gitDir == "" {
		if err != nil {
			log.Printf("divergence gittag %s: %v", node.Key(), err)
		}
		return nil
	}
	pubDir, err := df.Fetch(ctx, node)
	if err != nil {
		log.Printf("divergence fetch %s: %v", node.Key(), err)
		return nil
	}
	rep, err := sir.SourceDivergence(pubDir, gitDir, false)
	if err != nil {
		log.Printf("divergence %s: %v", node.Key(), err)
		return nil
	}
	if rep.Matches || rep.SuspiciousScore < 0.5 {
		return nil
	}
	sev := "MEDIUM"
	if rep.SuspiciousScore >= 1.0 {
		sev = "HIGH"
	}
	preview := rep.SuspiciousFiles
	if len(preview) > 3 {
		preview = preview[:3]
	}
	return &finding{
		Source:   lf,
		Package:  node.Name,
		Version:  node.Version,
		Rule:     "structural-divergence",
		Severity: sev,
		Details: fmt.Sprintf("published artifact diverges from git tag (score %.1f): %s",
			rep.SuspiciousScore, strings.Join(preview, ", ")),
	}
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
	thr, ok := sevOrder[strings.ToUpper(threshold)]
	if !ok {
		thr = 3 // default HIGH
	}
	for _, f := range findings {
		sev, ok := sevOrder[strings.ToUpper(f.Severity)]
		if ok && sev >= thr {
			return true
		}
	}
	return false
}

// commentMarker lets the GitHub Action find and update its own comment
// instead of posting a new one on every push.
const commentMarker = "<!-- sentinel-scan -->"

// renderComment builds the GitHub-flavored markdown PR comment. It leads with
// the runtime-enforcement preview — the capability→syscall→kill linkage that
// a registry-only scanner (Socket/Snyk) cannot produce, because it never
// resolves the syscall to the package.
func renderComment(findings []finding, gate string) string {
	var b strings.Builder
	b.WriteString(commentMarker + "\n")
	b.WriteString("## 🛡️ Sentinel supply-chain scan\n\n")

	if len(findings) == 0 {
		b.WriteString("No supply-chain findings. ✅\n")
		return b.String()
	}

	sorted := make([]finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sevOrder[strings.ToUpper(sorted[i].Severity)] > sevOrder[strings.ToUpper(sorted[j].Severity)]
	})

	fmt.Fprintf(&b, "**%d finding(s)** — gate: `%s`\n\n", len(findings), strings.ToUpper(gate))
	b.WriteString("| Severity | Package | Rule | Detail |\n|---|---|---|---|\n")
	for _, f := range sorted {
		pkg := f.Package
		if f.Version != "" {
			pkg += "@" + f.Version
		}
		detail := strings.ReplaceAll(f.Details, "|", "\\|")
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", f.Severity, pkg, f.Rule, detail)
	}

	var linked []finding
	for _, f := range sorted {
		if f.Linkage != "" {
			linked = append(linked, f)
		}
	}
	if len(linked) > 0 {
		b.WriteString("\n### ⚡ Runtime enforcement preview\n")
		b.WriteString("These packages gained capabilities that Sentinel's in-cluster agent attributes to the package and **kills at the kernel** if they fire in production:\n\n")
		for _, f := range linked {
			pkg := f.Package
			if f.Version != "" {
				pkg += "@" + f.Version
			}
			fmt.Fprintf(&b, "- **%s** — %s\n", pkg, f.Linkage)
		}
		b.WriteString("\n> Unlike registry-only scanners, Sentinel links the package to the syscall and blocks it at runtime. Merge with caution.\n")
	}
	return b.String()
}
