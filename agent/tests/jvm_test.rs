//! Integration tests for JVM perf-map attribution.

use sentinel_agent::jvm::{is_java_binary, parse_jvm_symbol};
use std::path::Path;

#[test]
fn parses_jvm_symbol_with_package() {
    let f = parse_jvm_symbol("java/lang/String.hashCode");
    assert_eq!(f.class_name, "java.lang.String");
    assert_eq!(f.method_name, "hashCode");
    assert_eq!(f.package_name, "java.lang");
}

#[test]
fn parses_deeply_nested_package() {
    let f = parse_jvm_symbol("com/mycompany/myservice/api/Controller.handleRequest");
    assert_eq!(f.class_name, "com.mycompany.myservice.api.Controller");
    assert_eq!(f.method_name, "handleRequest");
    assert_eq!(f.package_name, "com.mycompany.myservice.api");
}

#[test]
fn parses_symbol_with_descriptor() {
    let f = parse_jvm_symbol("java/lang/String.hashCode()I");
    assert_eq!(f.class_name, "java.lang.String");
    assert_eq!(f.method_name, "hashCode");
}

#[test]
fn parses_symbol_without_method() {
    let f = parse_jvm_symbol("org/example/Utils");
    assert_eq!(f.class_name, "org.example.Utils");
    assert_eq!(f.method_name, "");
    assert_eq!(f.package_name, "org.example");
}

#[test]
fn is_java_binary_accepts_java() {
    assert!(is_java_binary(Path::new("/usr/bin/java")));
    assert!(is_java_binary(Path::new("/usr/lib/jvm/java-17/bin/java")));
}

#[test]
fn is_java_binary_rejects_others() {
    assert!(!is_java_binary(Path::new("/usr/bin/python3")));
    assert!(!is_java_binary(Path::new("/usr/local/bin/node")));
    assert!(!is_java_binary(Path::new("/usr/bin/bash")));
}

#[test]
fn perf_map_lookup_resolves_jvm_frame() {
    // Use a synthetic pid to avoid colliding with a real perf map.
    let pid = 8_888_888u32;
    let path = format!("/tmp/perf-{}.map", pid);
    let _ = std::fs::remove_file(&path);
    std::fs::write(
        &path,
        "00007f8a1b2c3d4e 100 java/lang/String.hashCode\n00007f8a1b2c3e4e 80 com/example/App.main\n",
    )
    .unwrap();

    let frame = sentinel_agent::jvm::resolve_frame(pid, 0x00007f8a1b2c3d4f).expect("must resolve");
    assert_eq!(frame.class_name, "java.lang.String");
    assert_eq!(frame.method_name, "hashCode");
    assert_eq!(frame.package_name, "java.lang");

    let frame2 = sentinel_agent::jvm::resolve_frame(pid, 0x00007f8a1b2c3e4e).expect("must resolve");
    assert_eq!(frame2.class_name, "com.example.App");
    assert_eq!(frame2.method_name, "main");

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn resolve_frame_zero_returns_none() {
    assert!(sentinel_agent::jvm::resolve_frame(1, 0).is_none());
}
