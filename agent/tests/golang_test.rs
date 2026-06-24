//! Integration tests for Go runtime attribution.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use sentinel_agent::golang::{
    discover_go_pids_in_dir, extract_go_package, is_go_binary, resolve_frame,
};

#[test]
fn is_go_binary_name_heuristic() {
    assert!(is_go_binary(Path::new("/usr/local/bin/go")));
    assert!(is_go_binary(Path::new("/opt/my-go-app")));
    assert!(!is_go_binary(Path::new("/usr/bin/python3")));
}

#[test]
fn discover_go_pids_mock_proc() {
    let tmp = format!("/tmp/sentinel-go-test-{}", std::process::id());
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // pid 1111 — detected by comm containing "go"
    let d1 = Path::new(&tmp).join("1111");
    fs::create_dir(&d1).unwrap();
    fs::write(d1.join("comm"), "my-go-server\n").unwrap();

    // pid 2222 — not go
    let d2 = Path::new(&tmp).join("2222");
    fs::create_dir(&d2).unwrap();
    fs::write(d2.join("comm"), "python3\n").unwrap();

    // pid 3333 — detected by exe name heuristic
    let d3 = Path::new(&tmp).join("3333");
    fs::create_dir(&d3).unwrap();
    let fake_bin = Path::new(&tmp).join("fake-go-binary");
    fs::write(&fake_bin, b"").unwrap();
    symlink(&fake_bin, d3.join("exe")).unwrap();
    fs::write(d3.join("comm"), "fake-go-binary\n").unwrap();

    let pids = discover_go_pids_in_dir(Path::new(&tmp));
    assert!(pids.contains(&1111));
    assert!(!pids.contains(&2222));
    assert!(pids.contains(&3333));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn resolve_frame_mock_perf_map() {
    let pid = 9_999_996u32;
    let path = format!("/tmp/perf-{}.map", pid);
    let _ = fs::remove_file(&path);
    fs::write(&path, "7f8a1b2c3d4e 40 net/http.(*Client).Do\n").unwrap();

    let frame = resolve_frame(pid, 0x7f8a1b2c3d4e + 0x10);
    assert!(frame.is_some());
    let frame = frame.unwrap();
    assert_eq!(frame.function, "net/http.(*Client).Do");

    let _ = fs::remove_file(&path);
}

#[test]
fn resolve_frame_zero_ip_returns_none() {
    assert!(resolve_frame(1, 0).is_none());
}

#[test]
fn extract_go_package_parses_symbols() {
    assert_eq!(
        extract_go_package("github.com/aws/aws-sdk-go-v2/service/s3.GetObject"),
        Some("github.com/aws/aws-sdk-go-v2/service/s3".into())
    );
    assert_eq!(extract_go_package("main.main"), Some("main".into()));
    assert_eq!(
        extract_go_package("runtime.casgstatus"),
        Some("runtime".into())
    );
    assert_eq!(extract_go_package("NoDot"), None);
}
