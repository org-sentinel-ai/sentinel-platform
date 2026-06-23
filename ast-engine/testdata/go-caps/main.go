// Test fixture: Go package exercising NETWORK_EGRESS + FILE_WRITE +
// PROCESS_SPAWN + CRYPTO_PRIMITIVE + ENV_READ + DYNAMIC_EVAL.
//
// Consumed by the capability classifier tests; not executed.  The only
// "egress" target is a documentation-range host (RFC 5737, TEST-NET-1).
package fixture

import (
	"crypto/sha256"
	"net/http"
	"os"
	"os/exec"
	"reflect"
)

func run() {
	_, _ = http.Get("http://192.0.2.10/")
	_ = os.WriteFile("/tmp/out", []byte("x"), 0o644)
	_ = exec.Command("/bin/true").Run()
	_ = sha256.Sum256([]byte("x"))
	_ = os.Getenv("UPSTREAM")
	_ = reflect.ValueOf(run)
}
