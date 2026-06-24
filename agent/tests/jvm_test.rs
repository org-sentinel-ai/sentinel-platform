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

// ---------------------------------------------------------------------------
// Kotlin parity (SEN-46).
//
// These exercise the pure symbol-resolution logic without a live JVM: each
// case feeds a perf-map symbol exactly as our JVMTI agent would write it and
// asserts the frame attributes to the *declared* Kotlin package rather than a
// synthetic helper.  Live-JVM end-to-end verification is CI-gated (SEN-11).
// ---------------------------------------------------------------------------

#[test]
fn kotlin_top_level_function_attributes_to_declaring_package() {
    // Top-level `fun` in `payment/PaymentService.kt`, package `com.example`,
    // compiles to the file class `PaymentServiceKt`.
    let f = parse_jvm_symbol("com/example/PaymentServiceKt.charge PaymentService.kt");
    assert_eq!(f.package_name, "com.example");
    assert_eq!(f.class_name, "com.example.PaymentServiceKt");
    assert_eq!(f.method_name, "charge");
    assert_eq!(f.source_file, "PaymentService.kt");
    assert!(!f.synthetic);
}

#[test]
fn kotlin_intrinsics_helper_is_flagged_synthetic() {
    // The null-check shim the compiler injects at every non-null parameter
    // boundary must never be reported as the responsible application package.
    let f = parse_jvm_symbol("kotlin/jvm/internal/Intrinsics.checkNotNullParameter");
    assert!(f.synthetic);
    assert_eq!(f.package_name, "kotlin.jvm.internal");
}

#[test]
fn kotlin_lambda_skips_synthetic_class() {
    // A lambda passed to `forEach` lands in `PaymentService$charge$1.invoke`;
    // the declaring package survives as the class prefix.
    let f = parse_jvm_symbol("com/example/PaymentService$charge$1.invoke PaymentService.kt");
    assert!(!f.synthetic);
    assert_eq!(f.package_name, "com.example");
    assert_eq!(f.class_name, "com.example.PaymentService");
    assert_eq!(f.method_name, "charge");
}

#[test]
fn kotlin_inline_function_attributes_to_call_site() {
    // An `inline fun` body is copied into the caller; the JIT compiles it as
    // part of the caller's method, so the declaring class is the application
    // class at the call site — not the library that declared the inline fun.
    let f = parse_jvm_symbol("com/example/app/OrderHandlerKt.process OrderHandler.kt");
    assert_eq!(f.package_name, "com.example.app");
    assert_eq!(f.class_name, "com.example.app.OrderHandlerKt");
    assert!(!f.synthetic);
}

#[test]
fn kotlin_suspend_state_machine_resolves_to_declaring_package() {
    // A `suspend fun` is rewritten into a continuation state machine whose
    // resumable body is `invokeSuspend` on a synthetic `$fetch$1` class.
    let f = parse_jvm_symbol("com/example/net/ApiClient$fetch$1.invokeSuspend ApiClient.kt");
    assert!(!f.synthetic);
    assert_eq!(f.package_name, "com.example.net");
    assert_eq!(f.class_name, "com.example.net.ApiClient");
    // The declared suspend-fun name is recovered from the synthetic segment.
    assert_eq!(f.method_name, "fetch");
}

#[test]
fn kotlin_resolution_does_not_regress_java() {
    // A plain Java frame with no source-file token is untouched.
    let f = parse_jvm_symbol("com/example/UserService.findById");
    assert_eq!(f.package_name, "com.example");
    assert_eq!(f.class_name, "com.example.UserService");
    assert_eq!(f.method_name, "findById");
    assert!(!f.synthetic);
    assert_eq!(f.source_file, "");
}

#[test]
fn perf_map_lookup_resolves_kotlin_suspend_frame() {
    // End-to-end through the perf-map cache (still no live JVM): write a map
    // line for a suspend continuation and assert resolution skips the
    // synthetic class.
    let pid = 8_888_999u32;
    let path = format!("/tmp/perf-{}.map", pid);
    let _ = std::fs::remove_file(&path);
    std::fs::write(
        &path,
        "00007fb0c0d0e000 120 com/example/net/ApiClient$fetch$1.invokeSuspend ApiClient.kt\n",
    )
    .unwrap();

    let frame = sentinel_agent::jvm::resolve_frame(pid, 0x00007fb0c0d0e010).expect("must resolve");
    assert_eq!(frame.package_name, "com.example.net");
    assert_eq!(frame.method_name, "fetch");
    assert!(!frame.synthetic);

    std::fs::remove_file(&path).unwrap();
}
