package parsers

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// ---------------------------------------------------------------------------
// pom.xml
//
// We parse a Maven POM for its <dependency> entries. Real Maven
// resolution is a heavy operation (transitive scopes, parent POMs,
// effective-POM merging, BOM imports, property substitution). For
// supply-chain lockfile extraction we deliberately operate at the
// declared-dependency layer:
//
//   * The top-level <dependencies>/<dependency> list becomes Direct nodes.
//   * Versions in <dependencyManagement>/<dependencies>/<dependency> seed a
//     version map that fills in missing version="" attributes in the
//     direct list (one level of resolution, as requested).
//   * Properties referenced as ${foo} in versions are substituted from
//     <properties>; unresolved placeholders fall through to the literal
//     so downstream consumers can flag them.
//
// Out of scope (deferred until tree-sitter / effective-POM tooling lands):
//   * Parent POM inheritance.
//   * Transitive dependency resolution.
//   * <dependencyManagement> BOM `<scope>import</scope>` imports.
// ---------------------------------------------------------------------------

type MavenPomParser struct{}

func (MavenPomParser) Name() string { return "pom.xml" }

type mavenProject struct {
	XMLName              xml.Name              `xml:"project"`
	GroupID              string                `xml:"groupId"`
	ArtifactID           string                `xml:"artifactId"`
	Version              string                `xml:"version"`
	Properties           mavenProperties       `xml:"properties"`
	Dependencies         mavenDependencyList   `xml:"dependencies"`
	DependencyManagement mavenDependencyMgmt   `xml:"dependencyManagement"`
}

type mavenDependencyMgmt struct {
	Dependencies mavenDependencyList `xml:"dependencies"`
}

type mavenDependencyList struct {
	Dependency []mavenDependency `xml:"dependency"`
}

type mavenDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

// mavenProperties is decoded by unmarshalling arbitrary child elements
// into a map[name]value. <properties><foo>1.0</foo></properties>
// becomes {"foo": "1.0"}.
type mavenProperties struct {
	Values map[string]string
}

func (p *mavenProperties) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	p.Values = map[string]string{}
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case xml.StartElement:
			var value string
			if err := d.DecodeElement(&value, &v); err != nil {
				return err
			}
			p.Values[v.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			if v.Name == start.Name {
				return nil
			}
		}
	}
}

func (p MavenPomParser) Parse(content []byte) (*deptree.DepTree, error) {
	var proj mavenProject
	if err := xml.Unmarshal(content, &proj); err != nil {
		return nil, fmt.Errorf("pom.xml: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemMaven}

	// Build the version map from <dependencyManagement> first; direct
	// <dependency> entries without a <version> inherit from it.
	managed := map[string]string{}
	for _, d := range proj.DependencyManagement.Dependencies.Dependency {
		key := d.GroupID + ":" + d.ArtifactID
		managed[key] = resolveMavenProperty(d.Version, proj.Properties.Values)
	}

	// Root project node (used as Edge parent for declared deps).
	rootName := strings.TrimSpace(proj.GroupID + ":" + proj.ArtifactID)
	rootVersion := resolveMavenProperty(proj.Version, proj.Properties.Values)
	rootKey := ""
	if rootName != ":" && proj.ArtifactID != "" {
		root := deptree.Node{
			Ecosystem: deptree.EcosystemMaven,
			Name:      rootName,
			Version:   defaultIfEmpty(rootVersion, "root"),
		}
		t.AddNode(root)
		rootKey = root.Key()
	}

	for _, d := range proj.Dependencies.Dependency {
		name := strings.TrimSpace(d.GroupID + ":" + d.ArtifactID)
		if name == ":" || d.ArtifactID == "" {
			continue
		}
		version := resolveMavenProperty(d.Version, proj.Properties.Values)
		if version == "" {
			version = managed[d.GroupID+":"+d.ArtifactID]
		}
		if version == "" {
			// Unresolvable: skip rather than emit a broken node.
			continue
		}
		node := deptree.Node{
			Ecosystem: deptree.EcosystemMaven,
			Name:      name,
			Version:   version,
			Direct:    true,
		}
		t.AddNode(node)
		if rootKey != "" {
			t.Edges = append(t.Edges, deptree.Edge{
				Parent: rootKey,
				Child:  node.Key(),
			})
		}
	}

	t.Sort()
	return t, nil
}

// resolveMavenProperty expands `${foo}` references against the
// <properties> map. If the placeholder is unresolved the original
// string is returned verbatim so callers can detect the failure.
func resolveMavenProperty(v string, props map[string]string) string {
	v = strings.TrimSpace(v)
	if !strings.Contains(v, "${") {
		return v
	}
	out := v
	for k, val := range props {
		out = strings.ReplaceAll(out, "${"+k+"}", val)
	}
	return out
}

func defaultIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
