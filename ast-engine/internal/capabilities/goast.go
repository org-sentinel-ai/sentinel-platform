package capabilities

// Go source-level capability classification.
//
// Unlike the regex-based signalRule path used for Python/JS (and, below,
// Java/Rust), Go is classified by parsing the real AST with the standard
// library go/parser + go/ast.  This is zero-dependency, already available
// in the toolchain, and strictly more precise than tree-sitter for Go:
// imports and call expressions are resolved structurally rather than by
// pattern matching, so we avoid false positives from comments/strings.
//
// Capability sinks are recognised two ways:
//   1. imported package path  (e.g. "net/http", "os/exec", "crypto/aes")
//   2. selector call expression (e.g. os.Getenv, os.WriteFile, reflect.*)

import (
	"go/ast"
	"go/parser"
	"go/token"
)

// goImportCaps maps a Go import path to the capability it grants by mere
// presence in the import set.  Prefix matches (path == key OR path has the
// key as a leading path segment) are honoured by goImportCapability.
var goImportCaps = map[string]Capability{
	"net":           NetworkEgress,
	"net/http":      NetworkEgress,
	"net/url":       NetworkEgress,
	"net/smtp":      NetworkEgress,
	"net/rpc":       NetworkEgress,
	"os/exec":       ProcessSpawn,
	"crypto":        CryptoPrimitive,
	"crypto/aes":    CryptoPrimitive,
	"crypto/cipher": CryptoPrimitive,
	"crypto/rsa":    CryptoPrimitive,
	"crypto/sha256": CryptoPrimitive,
	"crypto/md5":    CryptoPrimitive,
	"crypto/hmac":   CryptoPrimitive,
	"hash":          CryptoPrimitive,
	// reflect / plugin are the closest Go analogue to dynamic eval:
	// reflect.Value.Call and plugin.Open execute code chosen at runtime.
	"reflect": DynamicEval,
	"plugin":  DynamicEval,
}

// goCallCaps maps a "pkg.Func" selector to the capability it grants when
// invoked.  The pkg token is the trailing path element of the import (the
// default local name); aliased imports are resolved via the alias table.
var goCallCaps = map[string]Capability{
	// FILE_WRITE
	"os.Create":        FileWrite,
	"os.WriteFile":     FileWrite,
	"os.OpenFile":      FileWrite,
	"os.Mkdir":         FileWrite,
	"os.MkdirAll":      FileWrite,
	"ioutil.WriteFile": FileWrite,
	// ENV_READ
	"os.Getenv":    EnvRead,
	"os.LookupEnv": EnvRead,
	"os.Environ":   EnvRead,
	// PROCESS_SPAWN (exec.* covered by import, but Command/Start are the sinks)
	"exec.Command":        ProcessSpawn,
	"exec.CommandContext": ProcessSpawn,
	"syscall.Exec":        ProcessSpawn,
	// NETWORK_EGRESS
	"http.Get":  NetworkEgress,
	"http.Post": NetworkEgress,
	"net.Dial":  NetworkEgress,
	// DYNAMIC_EVAL
	"reflect.ValueOf": DynamicEval,
	"plugin.Open":     DynamicEval,
}

// scanGoSource parses a single .go file and folds any capability signals
// into caps.  Parse errors are tolerated (best-effort): a file that does
// not parse contributes no signals rather than failing the whole scan.
func scanGoSource(data []byte, caps CapabilitySet) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", data, parser.SkipObjectResolution)
	if err != nil || f == nil {
		return
	}

	// alias maps a file-local package identifier -> canonical trailing
	// import element, so os.Getenv still resolves when imported as
	// `import o "os"`.
	alias := map[string]string{}
	for _, imp := range f.Imports {
		path := importPath(imp)
		if path == "" {
			continue
		}
		if c, ok := goImportCapability(path); ok {
			caps[c] = true
		}
		local := trailingElem(path)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			local = imp.Name.Name
		}
		alias[local] = trailingElem(path)
	}

	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkg := ident.Name
		if canon, ok := alias[pkg]; ok {
			pkg = canon
		}
		if c, ok := goCallCaps[pkg+"."+sel.Sel.Name]; ok {
			caps[c] = true
		}
		return true
	})
}

// goImportCapability returns the capability granted by an import path,
// honouring exact and path-prefix matches (e.g. "crypto/ecdsa" matches the
// "crypto" rule).
func goImportCapability(path string) (Capability, bool) {
	if c, ok := goImportCaps[path]; ok {
		return c, true
	}
	for prefix, c := range goImportCaps {
		if len(path) > len(prefix) && path[:len(prefix)] == prefix && path[len(prefix)] == '/' {
			return c, true
		}
	}
	return "", false
}

// importPath strips the surrounding quotes from an import spec's path.
func importPath(imp *ast.ImportSpec) string {
	if imp.Path == nil {
		return ""
	}
	v := imp.Path.Value
	if len(v) >= 2 && (v[0] == '"' || v[0] == '`') {
		return v[1 : len(v)-1]
	}
	return v
}

// trailingElem returns the final path element ("net/http" -> "http").
func trailingElem(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
