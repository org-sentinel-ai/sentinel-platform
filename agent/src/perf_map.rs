//! Thin re-export of the V8 perf-map parser.
//!
//! Lives in its own module so unit tests under `agent/tests/` can
//! refer to it without pulling in the Tokio runtime that `nodejs.rs`
//! transitively requires.

pub use crate::nodejs::{
    extract_node_modules_package, read_perf_map, PerfMap, PerfMapCache, PerfMapEntry,
};
