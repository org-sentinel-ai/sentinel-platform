//! Runtime / interpreter detection helpers.
//!
//! Centralises the logic for "what runtime is this PID executing?" so
//! both the Python and Node.js uprobe attach loops share the same
//! `/proc` walking code.

use crate::nodejs;
use crate::python;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Runtime {
    Python(PathBuf),
    NodeJS(PathBuf),
    Other(PathBuf),
    Unknown,
}

/// Identify the runtime of a single PID by reading `/proc/<pid>/exe`.
pub fn classify(pid: u32) -> Runtime {
    let exe = match std::fs::read_link(format!("/proc/{}/exe", pid)) {
        Ok(p) => p,
        Err(_) => return Runtime::Unknown,
    };
    if python::is_python_binary(&exe) {
        Runtime::Python(exe)
    } else if nodejs::is_node_binary(&exe) {
        Runtime::NodeJS(exe)
    } else {
        Runtime::Other(exe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_for_invalid_pid() {
        // PID space is at most 2^22 — use a deliberately huge synthetic
        // value that cannot exist.
        assert_eq!(classify(u32::MAX), Runtime::Unknown);
    }
}
