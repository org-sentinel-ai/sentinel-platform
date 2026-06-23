// Package capabilities scans package source trees for capability signals
// (network egress, file write, process spawn, ...).  The output is a
// bitmap (CapabilitySet) plus the matched source locations for forensic
// drilldown.
package capabilities

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// Capability is a single high-level behaviour we care about.
type Capability string

const (
	NetworkEgress   Capability = "NETWORK_EGRESS"
	FileWrite       Capability = "FILE_WRITE"
	ProcessSpawn    Capability = "PROCESS_SPAWN"
	CryptoPrimitive Capability = "CRYPTO_PRIMITIVE"
	EnvRead         Capability = "ENV_READ"
	DynamicEval     Capability = "DYNAMIC_EVAL"
)

// CapabilitySet is a bitmap of capabilities; we use a set for ergonomic
// JSON serialisation and stable ordering.
type CapabilitySet map[Capability]bool

func (c CapabilitySet) Sorted() []Capability {
	out := make([]Capability, 0, len(c))
	for k, v := range c {
		if v {
			out = append(out, k)
		}
	}
	// Deterministic order for tests + cache keys.
	order := []Capability{NetworkEgress, FileWrite, ProcessSpawn, CryptoPrimitive, EnvRead, DynamicEval}
	sorted := make([]Capability, 0, len(out))
	for _, k := range order {
		if c[k] {
			sorted = append(sorted, k)
		}
	}
	return sorted
}

// signalRule pairs a capability with a regex and the file extensions
// where the regex is meaningful.
type signalRule struct {
	cap        Capability
	pattern    *regexp.Regexp
	extensions []string // empty == all
}

// rules covers the capability signals listed in the PRD §2.3.  These
// regexes are intentionally conservative; the goal is a binary signal
// (capability present / absent), not exhaustive call-graph analysis.
var rules = []signalRule{
	// NETWORK_EGRESS
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+socket\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`\bhttp\.client\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+requests\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*from\s+requests\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+urllib`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*from\s+urllib`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+aiohttp\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+httpx\b`), []string{".py"}},
	{NetworkEgress, regexp.MustCompile(`require\(['"](node:)?(net|http|https|dgram)['"]\)`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{NetworkEgress, regexp.MustCompile(`from\s+['"](node:)?(net|http|https|dgram)['"]`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{NetworkEgress, regexp.MustCompile(`require\(['"](axios|node-fetch|got|undici)['"]\)`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{NetworkEgress, regexp.MustCompile(`\bfetch\s*\(`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// FILE_WRITE
	{FileWrite, regexp.MustCompile(`\bopen\s*\([^)]*['"][wa]b?['"]`), []string{".py"}},
	{FileWrite, regexp.MustCompile(`\bos\.write\b`), []string{".py"}},
	{FileWrite, regexp.MustCompile(`\bshutil\.copy`), []string{".py"}},
	{FileWrite, regexp.MustCompile(`\bfs\.(write|writeFile|appendFile|createWriteStream)`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{FileWrite, regexp.MustCompile(`\bwriteFileSync\b`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// PROCESS_SPAWN
	{ProcessSpawn, regexp.MustCompile(`\bsubprocess\.`), []string{".py"}},
	{ProcessSpawn, regexp.MustCompile(`\bos\.(system|popen|spawn|exec)`), []string{".py"}},
	{ProcessSpawn, regexp.MustCompile(`require\(['"]child_process['"]\)`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{ProcessSpawn, regexp.MustCompile(`from\s+['"]child_process['"]`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{ProcessSpawn, regexp.MustCompile(`\b(spawn|spawnSync|exec|execSync|execFile|execFileSync)\s*\(`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// CRYPTO_PRIMITIVE
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*import\s+hashlib\b`), []string{".py"}},
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*import\s+cryptography\b`), []string{".py"}},
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*from\s+cryptography`), []string{".py"}},
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*import\s+Crypto\b`), []string{".py"}},
	{CryptoPrimitive, regexp.MustCompile(`require\(['"](node:)?crypto['"]\)`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{CryptoPrimitive, regexp.MustCompile(`from\s+['"](node:)?crypto['"]`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{CryptoPrimitive, regexp.MustCompile(`crypto\.(createCipher|createHash|createHmac|randomBytes)`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// ENV_READ
	{EnvRead, regexp.MustCompile(`\bos\.environ\b`), []string{".py"}},
	{EnvRead, regexp.MustCompile(`\bos\.getenv\b`), []string{".py"}},
	{EnvRead, regexp.MustCompile(`\bprocess\.env\b`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// DYNAMIC_EVAL
	{DynamicEval, regexp.MustCompile(`(?m)\beval\s*\(`), []string{".py", ".js", ".ts", ".mjs", ".cjs"}},
	{DynamicEval, regexp.MustCompile(`(?m)\bexec\s*\(`), []string{".py"}},
	{DynamicEval, regexp.MustCompile(`\bnew\s+Function\s*\(`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{DynamicEval, regexp.MustCompile(`\bFunction\s*\(['"]`), []string{".js", ".ts", ".mjs", ".cjs"}},
	{DynamicEval, regexp.MustCompile(`\b(vm|node:vm)\.run`), []string{".js", ".ts", ".mjs", ".cjs"}},

	// ---------------------------------------------------------------------
	// Java (.java).  Tree-sitter (smacker/go-tree-sitter/java) was evaluated
	// but its CGO grammar build is unreliable in the offline CI sandbox, so
	// Java uses the same conservative source-level signalRule style as py/js
	// — matched against import statements and well-known sink call sites.
	// ---------------------------------------------------------------------
	// NETWORK_EGRESS
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+java\.net\.`), []string{".java"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+java\.net\.http\.`), []string{".java"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+javax\.net\.`), []string{".java"}},
	{NetworkEgress, regexp.MustCompile(`\b(HttpClient|HttpURLConnection|Socket|ServerSocket|DatagramSocket)\b`), []string{".java"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*import\s+okhttp3\.`), []string{".java"}},
	// FILE_WRITE
	{FileWrite, regexp.MustCompile(`\b(FileOutputStream|FileWriter|BufferedWriter|RandomAccessFile)\b`), []string{".java"}},
	{FileWrite, regexp.MustCompile(`\bFiles\.(write|newOutputStream|newBufferedWriter|createFile)\b`), []string{".java"}},
	// PROCESS_SPAWN
	{ProcessSpawn, regexp.MustCompile(`\b(ProcessBuilder)\b`), []string{".java"}},
	{ProcessSpawn, regexp.MustCompile(`\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\b`), []string{".java"}},
	// CRYPTO_PRIMITIVE
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*import\s+java\.security\.`), []string{".java"}},
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*import\s+javax\.crypto\.`), []string{".java"}},
	{CryptoPrimitive, regexp.MustCompile(`\b(MessageDigest|Cipher|KeyGenerator|Mac|Signature)\.getInstance\b`), []string{".java"}},
	// ENV_READ
	{EnvRead, regexp.MustCompile(`\bSystem\.getenv\b`), []string{".java"}},
	{EnvRead, regexp.MustCompile(`\bProcessHandle\.current\s*\(\s*\)\s*\.info\b`), []string{".java"}},
	// DYNAMIC_EVAL — reflection + JS scripting engines are Java's eval analogue.
	{DynamicEval, regexp.MustCompile(`\bClass\.forName\b`), []string{".java"}},
	{DynamicEval, regexp.MustCompile(`(?m)^\s*import\s+javax\.script\.`), []string{".java"}},
	{DynamicEval, regexp.MustCompile(`\bScriptEngineManager\b`), []string{".java"}},
	{DynamicEval, regexp.MustCompile(`\b\.getDeclaredMethod\s*\(`), []string{".java"}},

	// ---------------------------------------------------------------------
	// Rust (.rs).  Same rationale as Java: tree-sitter's CGO grammar build
	// is not dependable offline, so Rust is classified by source-level rules
	// over `use` paths and fully-qualified sink calls.
	// ---------------------------------------------------------------------
	// NETWORK_EGRESS
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*use\s+std::net\b`), []string{".rs"}},
	{NetworkEgress, regexp.MustCompile(`\bstd::net::(TcpStream|TcpListener|UdpSocket)\b`), []string{".rs"}},
	{NetworkEgress, regexp.MustCompile(`(?m)^\s*use\s+(reqwest|hyper|tokio::net|ureq)\b`), []string{".rs"}},
	// FILE_WRITE
	{FileWrite, regexp.MustCompile(`\bstd::fs::(write|create|OpenOptions)\b`), []string{".rs"}},
	{FileWrite, regexp.MustCompile(`\bFile::create\b`), []string{".rs"}},
	{FileWrite, regexp.MustCompile(`\.write_all\s*\(`), []string{".rs"}},
	// PROCESS_SPAWN
	{ProcessSpawn, regexp.MustCompile(`(?m)^\s*use\s+std::process\b`), []string{".rs"}},
	{ProcessSpawn, regexp.MustCompile(`\b(Command|process::Command)::new\b`), []string{".rs"}},
	// CRYPTO_PRIMITIVE
	{CryptoPrimitive, regexp.MustCompile(`(?m)^\s*use\s+(ring|openssl|sha2|sha1|md5|aes|hmac|rsa|sodiumoxide)\b`), []string{".rs"}},
	// ENV_READ
	{EnvRead, regexp.MustCompile(`\bstd::env::(var|vars|var_os)\b`), []string{".rs"}},
	{EnvRead, regexp.MustCompile(`(?m)^\s*use\s+std::env\b`), []string{".rs"}},
	// DYNAMIC_EVAL — dynamic library loading is Rust's closest analogue.
	{DynamicEval, regexp.MustCompile(`(?m)^\s*use\s+libloading\b`), []string{".rs"}},
	{DynamicEval, regexp.MustCompile(`\bLibrary::(new|open)\b`), []string{".rs"}},
}

// Classifier scans a source tree and emits a CapabilitySet, optionally
// caching results by node key + integrity hash.
type Classifier struct {
	mu    sync.RWMutex
	cache map[string]CapabilitySet
}

func NewClassifier() *Classifier {
	return &Classifier{cache: map[string]CapabilitySet{}}
}

// Scan walks the given directory and returns the set of capabilities
// observed in any file.  Cache key is dependency node key + integrity.
func (c *Classifier) Scan(node deptree.Node, dir string) (CapabilitySet, error) {
	key := node.Key() + "|" + node.IntegrityHash
	c.mu.RLock()
	if cached, ok := c.cache[key]; ok {
		c.mu.RUnlock()
		return cached, nil
	}
	c.mu.RUnlock()

	caps := CapabilitySet{}

	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // tolerate unreadable files; continue
		}
		if d.IsDir() {
			// Skip vendored deps / VCS / virtualenvs.
			base := strings.ToLower(d.Name())
			switch base {
			case ".git", "node_modules", "__pycache__", "dist", "build", ".tox", ".venv", "venv":
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == "" {
			return nil
		}
		// Only read text files we know about.
		if !isInterestingExt(ext) {
			return nil
		}
		info, _ := d.Info()
		if info != nil && info.Size() > 1<<20 { // 1 MiB cap per file
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if ext == ".go" {
			// Go is classified structurally via go/parser; see goast.go.
			scanGoSource(data, caps)
			return nil
		}
		for _, r := range rules {
			if caps[r.cap] {
				continue // already matched somewhere
			}
			if len(r.extensions) > 0 && !contains(r.extensions, ext) {
				continue
			}
			if r.pattern.Match(data) {
				caps[r.cap] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.cache[key] = caps
	c.mu.Unlock()
	return caps, nil
}

// ScanBytes runs the classifier against an in-memory file of the given
// extension.  Useful for unit tests + small-package fast paths.
func ScanBytes(ext string, data []byte) CapabilitySet {
	caps := CapabilitySet{}
	ext = strings.ToLower(ext)
	if ext == ".go" {
		// Go is classified structurally via go/parser; see goast.go.
		scanGoSource(data, caps)
		return caps
	}
	for _, r := range rules {
		if caps[r.cap] {
			continue
		}
		if len(r.extensions) > 0 && !contains(r.extensions, ext) {
			continue
		}
		if r.pattern.Match(data) {
			caps[r.cap] = true
		}
	}
	return caps
}

func isInterestingExt(ext string) bool {
	switch ext {
	case ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".go", ".java", ".rs":
		return true
	}
	return false
}

func contains(slice []string, s string) bool {
	for _, x := range slice {
		if x == s {
			return true
		}
	}
	return false
}
