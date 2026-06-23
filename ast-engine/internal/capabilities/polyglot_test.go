package capabilities

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// TestScanBytesGo verifies the go/parser-backed classifier resolves
// imports + sink calls for every capability, and that benign code yields
// nothing (negative case).
func TestScanBytesGo(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want Capability
	}{
		{"network-import", "package p\nimport \"net/http\"\nfunc f(){ http.Get(\"x\") }", NetworkEgress},
		{"file-write", "package p\nimport \"os\"\nfunc f(){ os.WriteFile(\"a\", nil, 0) }", FileWrite},
		{"process-spawn", "package p\nimport \"os/exec\"\nfunc f(){ exec.Command(\"sh\") }", ProcessSpawn},
		{"crypto", "package p\nimport \"crypto/aes\"\nvar _ = aes.BlockSize", CryptoPrimitive},
		{"crypto-subpkg", "package p\nimport \"crypto/ecdsa\"\nvar _ = ecdsa.PublicKey{}", CryptoPrimitive},
		{"env-read", "package p\nimport \"os\"\nvar _ = os.Getenv(\"X\")", EnvRead},
		{"dynamic-eval", "package p\nimport \"reflect\"\nvar _ = reflect.ValueOf(0)", DynamicEval},
		{"aliased-env", "package p\nimport o \"os\"\nvar _ = o.Getenv(\"X\")", EnvRead},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caps := ScanBytes(".go", []byte(tc.src))
			if !caps[tc.want] {
				t.Fatalf("expected %s; got %+v", tc.want, caps)
			}
		})
	}

	// Negative case: a benign string-only program triggers nothing.  In
	// particular "os.Getenv" inside a string literal must NOT match (the
	// regex path would false-positive here; the AST path does not).
	benign := []byte("package p\nvar doc = \"call os.Getenv and exec.Command\"\nfunc f() string { return doc }")
	if caps := ScanBytes(".go", benign); len(caps) != 0 {
		t.Fatalf("expected no capabilities for benign Go; got %+v", caps)
	}
}

// TestScanBytesJava verifies the Java signalRule path.
func TestScanBytesJava(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want Capability
	}{
		{"network", "import java.net.http.HttpClient;\nclass C { HttpClient c; }", NetworkEgress},
		{"file-write", "class C { void f(){ new FileOutputStream(\"a\"); } }", FileWrite},
		{"process-spawn", "class C { void f(){ new ProcessBuilder(\"sh\"); } }", ProcessSpawn},
		{"crypto", "class C { void f(){ MessageDigest.getInstance(\"SHA-256\"); } }", CryptoPrimitive},
		{"env-read", "class C { void f(){ System.getenv(\"X\"); } }", EnvRead},
		{"dynamic-eval", "class C { void f(){ Class.forName(\"X\"); } }", DynamicEval},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caps := ScanBytes(".java", []byte(tc.src))
			if !caps[tc.want] {
				t.Fatalf("expected %s; got %+v", tc.want, caps)
			}
		})
	}

	benign := []byte("class C { int add(int a, int b){ return a + b; } }")
	if caps := ScanBytes(".java", benign); len(caps) != 0 {
		t.Fatalf("expected no capabilities for benign Java; got %+v", caps)
	}
}

// TestScanBytesRust verifies the Rust signalRule path.
func TestScanBytesRust(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want Capability
	}{
		{"network", "use std::net::TcpStream;\nfn f(){}", NetworkEgress},
		{"file-write", "fn f(){ std::fs::write(\"a\", b\"x\"); }", FileWrite},
		{"process-spawn", "use std::process::Command;\nfn f(){}", ProcessSpawn},
		{"crypto", "use sha2::Sha256;\nfn f(){}", CryptoPrimitive},
		{"env-read", "fn f(){ std::env::var(\"X\"); }", EnvRead},
		{"dynamic-eval", "use libloading::Library;\nfn f(){}", DynamicEval},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caps := ScanBytes(".rs", []byte(tc.src))
			if !caps[tc.want] {
				t.Fatalf("expected %s; got %+v", tc.want, caps)
			}
		})
	}

	benign := []byte("fn add(a: i32, b: i32) -> i32 { a + b }")
	if caps := ScanBytes(".rs", benign); len(caps) != 0 {
		t.Fatalf("expected no capabilities for benign Rust; got %+v", caps)
	}
}

// TestScanFixturesPolyglot drives the directory scanner against the
// committed go/java/rust fixtures, each of which exercises all six
// capabilities, and asserts the full set is recovered.
func TestScanFixturesPolyglot(t *testing.T) {
	all := []Capability{NetworkEgress, FileWrite, ProcessSpawn, CryptoPrimitive, EnvRead, DynamicEval}
	cases := []struct {
		dir string
		eco deptree.Ecosystem
	}{
		{"../../testdata/go-caps", deptree.EcosystemGoMod},
		{"../../testdata/java-caps", deptree.EcosystemMaven},
		{"../../testdata/rust-caps", deptree.EcosystemCargo},
	}
	for _, tc := range cases {
		t.Run(string(tc.eco), func(t *testing.T) {
			dir, _ := filepath.Abs(tc.dir)
			c := NewClassifier()
			caps, err := c.Scan(deptree.Node{Ecosystem: tc.eco, Name: "fixture", Version: "0"}, dir)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			for _, w := range all {
				if !caps[w] {
					t.Fatalf("%s: expected %s; got %+v", tc.eco, w, caps)
				}
			}
		})
	}
}

// TestScanPolyglotPerf asserts the <5s PRD criterion holds for a
// single-package scan of all three fixtures (well under budget here; this
// guards against a pathological regression).
func TestScanPolyglotPerf(t *testing.T) {
	dirs := []string{"../../testdata/go-caps", "../../testdata/java-caps", "../../testdata/rust-caps"}
	start := time.Now()
	for _, d := range dirs {
		dir, _ := filepath.Abs(d)
		if _, err := NewClassifier().Scan(deptree.Node{Name: "p", Version: "0"}, dir); err != nil {
			t.Fatalf("scan %s: %v", d, err)
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("polyglot scan exceeded 5s budget: %s", elapsed)
	}
}
