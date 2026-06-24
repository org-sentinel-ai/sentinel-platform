// Test fixture: Rust crate exercising NETWORK_EGRESS + FILE_WRITE +
// PROCESS_SPAWN + CRYPTO_PRIMITIVE + ENV_READ + DYNAMIC_EVAL.
//
// Consumed by the capability classifier tests; not executed.  The only
// "egress" target is a documentation-range host (RFC 5737, TEST-NET-1).
use std::net::TcpStream;
use std::process::Command;
use sha2::Sha256;
use libloading::Library;

fn run() {
    let _ = TcpStream::connect("192.0.2.10:80");
    let _ = std::fs::write("/tmp/out", b"x");
    let _ = Command::new("/bin/true").status();
    let _ = Sha256::default();
    let _ = std::env::var("UPSTREAM");
    let _ = unsafe { Library::new("libfoo.so") };
}
