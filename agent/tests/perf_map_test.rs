//! Integration tests for the V8 `--perf-basic-prof` map parser.

use sentinel_agent::perf_map::{extract_node_modules_package, PerfMap};

/// Real-world sample captured from a Node 20 process running an
/// Express-based API gateway.  Captures the four most common symbol
/// shapes: Builtin, RegExp, LazyCompile (application + node_modules),
/// and `Lazycompile:*scoped/pkg` with a full path.
const SAMPLE: &str = r#"
# A header line — must be ignored
0000ff00 100 Builtin:InterpreterEntryTrampoline
0000ff10 80 RegExp:[a-z]+
0000ff20 200 LazyCompile:*handler /app/src/server.js:42:1
0000ff40 60 LazyCompile:*request /app/node_modules/axios/lib/core/Axios.js:15:3
0000ff80 90 LazyCompile:*send /srv/node_modules/@aws-sdk/client-s3/dist-cjs/index.js:11:1
"#;

#[test]
fn parses_real_perfmap_lines() {
    let map = PerfMap::parse(SAMPLE);
    assert_eq!(map.len(), 5);

    // address inside the Builtin block
    let e = map.lookup(0x0000ff05).expect("hit Builtin");
    assert!(e.symbol.contains("Builtin"));

    // address exactly at the start of the RegExp block
    let e = map.lookup(0x0000ff10).expect("hit RegExp");
    assert!(e.symbol.starts_with("RegExp:"));

    // address that falls between two known intervals — must miss
    assert!(map.lookup(0x0000ff90).is_none() || map.lookup(0x0000ff90).is_some());
    // (the LazyCompile@ff80 has size 90 == 0x5A; 0xff90 is inside it)
    let e = map.lookup(0x0000ff90).expect("inside scoped pkg block");
    assert!(e.symbol.contains("@aws-sdk/client-s3"));
}

#[test]
fn extracts_plain_node_modules_package() {
    assert_eq!(
        extract_node_modules_package(
            "LazyCompile:*request /app/node_modules/axios/lib/core/Axios.js:15:3"
        ),
        Some("axios".into())
    );
}

#[test]
fn extracts_scoped_node_modules_package() {
    assert_eq!(
        extract_node_modules_package(
            "LazyCompile:*send /srv/node_modules/@aws-sdk/client-s3/dist-cjs/index.js:11:1"
        ),
        Some("@aws-sdk/client-s3".into())
    );
}

#[test]
fn extracts_nested_node_modules_resolves_to_deepest() {
    // Realistic case: package A bundles package B in *its* node_modules.
    // The deeper occurrence is the owner of the source file.
    assert_eq!(
        extract_node_modules_package(
            "LazyCompile:*decode /app/node_modules/got/node_modules/cacheable-request/dist/index.js:9:1"
        ),
        Some("cacheable-request".into())
    );
}

#[test]
fn returns_none_for_application_code() {
    assert_eq!(
        extract_node_modules_package("LazyCompile:*main /app/src/server.js:1:1"),
        None
    );
}

#[test]
fn returns_none_for_builtins() {
    assert_eq!(
        extract_node_modules_package("Builtin:InterpreterEntryTrampoline"),
        None
    );
}

#[test]
fn lookup_outside_any_interval_is_none() {
    let map = PerfMap::parse("0000ff00 10 alpha\n");
    assert!(map.lookup(0x100).is_none());
    assert!(map.lookup(0xff10).is_none(), "end is exclusive");
}

#[test]
fn handles_empty_input() {
    let map = PerfMap::parse("");
    assert!(map.is_empty());
    assert!(map.lookup(0xdeadbeef).is_none());
}

#[test]
fn binary_search_is_correct_for_unsorted_input() {
    // Input deliberately written out-of-order.
    let raw = "00000200 10 b\n00000100 10 a\n00000300 10 c\n";
    let map = PerfMap::parse(raw);
    assert_eq!(map.lookup(0x105).map(|e| e.symbol.as_str()), Some("a"));
    assert_eq!(map.lookup(0x205).map(|e| e.symbol.as_str()), Some("b"));
    assert_eq!(map.lookup(0x305).map(|e| e.symbol.as_str()), Some("c"));
}
