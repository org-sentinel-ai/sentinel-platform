//! Tier-1 In-VPC SLM HTTP client.
//!
//! The agent calls out to a lightweight Python FastAPI service that
//! returns an advisory `{score, label, latency_ms}` verdict.  All
//! failures are **fail-open** — the classifier returns a benign
//! verdict so that a missing SLM never blocks legitimate traffic.

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Feature vector sent to the SLM service.
#[derive(Debug, Clone, Serialize)]
pub struct SlmFeatures {
    pub freshness_days: i32,
    pub struct_hash: String,
    pub dst_class: String,
    pub syscall_trigram: String,
}

/// Verdict returned by the SLM service.
#[derive(Debug, Clone, Deserialize)]
pub struct SlmVerdict {
    pub score: f64,
    pub label: String,
    pub latency_ms: f64,
}

/// HTTP client for the SLM inference service.
#[derive(Debug, Clone)]
pub struct SlmClient {
    client: reqwest::Client,
    base_url: String,
}

impl SlmClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Classify a feature vector.  Never panics; network errors return a
    /// benign verdict with score 0.0 (fail-open).
    pub async fn classify(&self, features: &SlmFeatures) -> anyhow::Result<SlmVerdict> {
        let url = format!("{}/v1/classify", self.base_url);
        debug!(url = %url, ?features, "calling slm");

        let res = self
            .client
            .post(&url)
            .json(features)
            .timeout(std::time::Duration::from_millis(50))
            .send()
            .await;

        match res {
            Ok(resp) => {
                if resp.status().is_success() {
                    let verdict: SlmVerdict = resp.json().await.map_err(|e| {
                        warn!(error = %e, "failed to parse slm response");
                        e
                    })?;
                    debug!(score = verdict.score, label = %verdict.label, "slm verdict");
                    Ok(verdict)
                } else {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    warn!(status = %status, body = %body, "slm returned error");
                    Ok(fail_open_verdict())
                }
            }
            Err(e) if e.is_timeout() => {
                warn!(error = %e, "slm call timed out — failing open");
                Ok(fail_open_verdict())
            }
            Err(e) => {
                warn!(error = %e, "slm call failed — failing open");
                Ok(fail_open_verdict())
            }
        }
    }
}

fn fail_open_verdict() -> SlmVerdict {
    SlmVerdict {
        score: 0.0,
        label: "BENIGN".to_string(),
        latency_ms: 0.0,
    }
}

/// Derive a coarse destination class from an IPv4 string.
///
/// This is a lightweight heuristic used to populate the `dst_class`
/// feature when the agent does not yet have AST-derived metadata.
pub fn dst_class_from_ip(ip: &str) -> String {
    if ip == "169.254.169.254" {
        "metadata".to_string()
    } else if ip.starts_with("127.") {
        "loopback".to_string()
    } else if ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("172.16.")
        || ip.starts_with("172.17.")
        || ip.starts_with("172.18.")
        || ip.starts_with("172.19.")
        || ip.starts_with("172.20.")
        || ip.starts_with("172.21.")
        || ip.starts_with("172.22.")
        || ip.starts_with("172.23.")
        || ip.starts_with("172.24.")
        || ip.starts_with("172.25.")
        || ip.starts_with("172.26.")
        || ip.starts_with("172.27.")
        || ip.starts_with("172.28.")
        || ip.starts_with("172.29.")
        || ip.starts_with("172.30.")
        || ip.starts_with("172.31.")
    {
        "private".to_string()
    } else {
        "public".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_open_is_benign() {
        let v = fail_open_verdict();
        assert_eq!(v.score, 0.0);
        assert_eq!(v.label, "BENIGN");
    }

    #[test]
    fn dst_class_imds() {
        assert_eq!(dst_class_from_ip("169.254.169.254"), "metadata");
    }

    #[test]
    fn dst_class_loopback() {
        assert_eq!(dst_class_from_ip("127.0.0.1"), "loopback");
    }

    #[test]
    fn dst_class_private() {
        assert_eq!(dst_class_from_ip("10.0.0.1"), "private");
        assert_eq!(dst_class_from_ip("192.168.1.1"), "private");
        assert_eq!(dst_class_from_ip("172.16.0.1"), "private");
        assert_eq!(dst_class_from_ip("172.31.255.255"), "private");
    }

    #[test]
    fn dst_class_public() {
        assert_eq!(dst_class_from_ip("8.8.8.8"), "public");
        assert_eq!(dst_class_from_ip("1.1.1.1"), "public");
    }
}
