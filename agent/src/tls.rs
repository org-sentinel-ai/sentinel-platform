//! mTLS certificate provisioning and TLS config for the Sentinel agent.

use anyhow::{Context, Result};
use std::path::PathBuf;

/// Holds the CA certificate and the agent's own client certificate.
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    pub ca_cert_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
}

/// macOS stub — mTLS cert provisioning is not supported on macOS.
#[cfg(target_os = "macos")]
pub async fn load_or_request_certs(_control_plane: &str, _token: &str) -> Result<MtlsConfig> {
    anyhow::bail!("mTLS cert provisioning is not supported on macOS");
}

/// Load existing certs from `/var/lib/sentinel/certs/`, or request new
/// ones from the control plane using the one-time install token.
#[cfg(not(target_os = "macos"))]
pub async fn load_or_request_certs(control_plane: &str, token: &str) -> Result<MtlsConfig> {
    load_or_request_certs_with_dir(control_plane, token, PathBuf::from("/var/lib/sentinel/certs")).await
}

#[cfg(not(target_os = "macos"))]
async fn load_or_request_certs_with_dir(
    control_plane: &str,
    token: &str,
    cert_dir: PathBuf,
) -> Result<MtlsConfig> {
    let ca_path = cert_dir.join("ca.crt");
    let cert_path = cert_dir.join("client.crt");
    let key_path = cert_dir.join("client.key");

    if ca_path.exists() && cert_path.exists() && key_path.exists() {
        let ca_cert_pem = tokio::fs::read(&ca_path).await.context("read ca.crt")?;
        let client_cert_pem = tokio::fs::read(&cert_path).await.context("read client.crt")?;
        let client_key_pem = tokio::fs::read(&key_path).await.context("read client.key")?;
        return Ok(MtlsConfig {
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
        });
    }

    let url = format!("{}/api/v1/agent-certs", control_plane);
    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "token": token,
        "node_name": std::env::var("NODE_NAME").unwrap_or_else(|_| "unknown".into()),
    });
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .context("POST agent-certs")?;

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("cert request failed: {}", text);
    }

    let payload: serde_json::Value = resp.json().await.context("decode cert response")?;
    let ca_pem = payload["ca_cert"]
        .as_str()
        .context("missing ca_cert in response")?
        .as_bytes()
        .to_vec();
    let cert_pem = payload["cert"]
        .as_str()
        .context("missing cert in response")?
        .as_bytes()
        .to_vec();
    let key_pem = payload["key"]
        .as_str()
        .context("missing key in response")?
        .as_bytes()
        .to_vec();

    tokio::fs::create_dir_all(&cert_dir).await.ok();
    tokio::fs::write(&ca_path, &ca_pem)
        .await
        .context("write ca.crt")?;
    tokio::fs::write(&cert_path, &cert_pem)
        .await
        .context("write client.crt")?;
    tokio::fs::write(&key_path, &key_pem)
        .await
        .context("write client.key")?;

    Ok(MtlsConfig {
        ca_cert_pem: ca_pem,
        client_cert_pem: cert_pem,
        client_key_pem: key_pem,
    })
}

/// Build a `tonic::transport::ClientTlsConfig` from the loaded certs.
pub fn tls_config(cfg: &MtlsConfig) -> Result<tonic::transport::ClientTlsConfig> {
    let ca = tonic::transport::Certificate::from_pem(&cfg.ca_cert_pem);
    let identity = tonic::transport::Identity::from_pem(&cfg.client_cert_pem, &cfg.client_key_pem);
    Ok(tonic::transport::ClientTlsConfig::new()
        .ca_certificate(ca)
        .identity(identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::thread;

    fn mock_agent_certs_server(ca_cert: &str, cert: &str, key: &str) -> String {
        let response = serde_json::json!({
            "ca_cert": ca_cert,
            "cert": cert,
            "key": key,
        })
        .to_string();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let resp = response.clone();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(http.as_bytes());
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    #[cfg(not(target_os = "macos"))]
    async fn test_load_or_request_certs_from_server() {
        let tmp = std::env::temp_dir().join(format!("sentinel-test-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let server_url = mock_agent_certs_server("ca-pem-data", "cert-pem-data", "key-pem-data");
        let cfg = load_or_request_certs_with_dir(&server_url, "token", tmp.clone())
            .await
            .unwrap();

        assert_eq!(cfg.ca_cert_pem, b"ca-pem-data");
        assert_eq!(cfg.client_cert_pem, b"cert-pem-data");
        assert_eq!(cfg.client_key_pem, b"key-pem-data");

        assert!(tmp.join("ca.crt").exists());
        assert!(tmp.join("client.crt").exists());
        assert!(tmp.join("client.key").exists());

        // Second call should read from disk
        let cfg2 = load_or_request_certs_with_dir(&server_url, "token", tmp.clone())
            .await
            .unwrap();
        assert_eq!(cfg2.ca_cert_pem, b"ca-pem-data");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    #[cfg(not(target_os = "macos"))]
    async fn test_load_or_request_certs_persists_and_reloads() {
        let tmp = std::env::temp_dir().join(format!("sentinel-test-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        std::fs::write(tmp.join("ca.crt"), "ca-disk").unwrap();
        std::fs::write(tmp.join("client.crt"), "cert-disk").unwrap();
        std::fs::write(tmp.join("client.key"), "key-disk").unwrap();

        let server_url = mock_agent_certs_server("ca-server", "cert-server", "key-server");
        let cfg = load_or_request_certs_with_dir(&server_url, "token", tmp.clone())
            .await
            .unwrap();

        assert_eq!(cfg.ca_cert_pem, b"ca-disk");
        assert_eq!(cfg.client_cert_pem, b"cert-disk");
        assert_eq!(cfg.client_key_pem, b"key-disk");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_tls_config_builds() {
        let cfg = MtlsConfig {
            ca_cert_pem: b"fake-ca".to_vec(),
            client_cert_pem: b"fake-cert".to_vec(),
            client_key_pem: b"fake-key".to_vec(),
        };
        let result = tls_config(&cfg);
        assert!(result.is_ok());
        let _ = result.unwrap();
    }

    #[tokio::test]
    #[cfg(target_os = "macos")]
    async fn test_macos_stub() {
        let err = load_or_request_certs("http://localhost", "token")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("macOS"));
    }
}
