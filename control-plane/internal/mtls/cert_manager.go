package mtls

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CertManager generates, stores, and validates mTLS certificates for
// the Sentinel agent ↔ control-plane gRPC link.
type CertManager struct {
	mu        sync.RWMutex
	caCert    *x509.Certificate
	caKey     *rsa.PrivateKey
	caCertPEM []byte
	caKeyPEM  []byte

	storePath string // local directory fallback
	namespace string // k8s namespace
	inCluster bool
}

// NewCertManager creates a CertManager, loading an existing CA from
// K8s secrets (in-cluster) or the local filesystem, or generating a
// fresh self-signed CA if none is found.
func NewCertManager(storePath, namespace string) (*CertManager, error) {
	cm := &CertManager{
		storePath: storePath,
		namespace: namespace,
		inCluster: os.Getenv("KUBERNETES_SERVICE_HOST") != "",
	}
	if err := cm.loadOrGenerate(); err != nil {
		return nil, fmt.Errorf("load or generate CA: %w", err)
	}
	return cm, nil
}

func (cm *CertManager) loadOrGenerate() error {
	if cm.inCluster {
		if certPEM, keyPEM, err := cm.loadFromK8sSecret(); err == nil {
			if err := cm.parseCA(certPEM, keyPEM); err == nil {
				return nil
			}
		}
	}

	certPath := filepath.Join(cm.storePath, "ca.crt")
	keyPath := filepath.Join(cm.storePath, "ca.key")
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			if err := cm.parseCA(certPEM, keyPEM); err == nil {
				return nil
			}
		}
	}

	return cm.generateAndStoreCA()
}

func (cm *CertManager) parseCA(certPEM, keyPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err2 != nil {
			return fmt.Errorf("parse CA key: %w", err2)
		}
		var ok bool
		key, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("CA key is not RSA")
		}
	}

	cm.caCert = cert
	cm.caKey = key
	cm.caCertPEM = append([]byte(nil), certPEM...)
	cm.caKeyPEM = append([]byte(nil), keyPEM...)
	return nil
}

func (cm *CertManager) generateAndStoreCA() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.generateAndStoreCAUnsafe()
}

// generateAndStoreCAUnsafe does the actual CA generation and persistence.
// The caller must hold cm.mu.
func (cm *CertManager) generateAndStoreCAUnsafe() error {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Sentinel"},
			CommonName:   "Sentinel CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse generated CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	cm.caCert = cert
	cm.caKey = key
	cm.caCertPEM = certPEM
	cm.caKeyPEM = keyPEM

	if cm.inCluster {
		if err := cm.saveToK8sSecret(certPEM, keyPEM); err == nil {
			return nil
		}
	}
	_ = os.MkdirAll(cm.storePath, 0750)
	_ = os.WriteFile(filepath.Join(cm.storePath, "ca.crt"), certPEM, 0640)
	_ = os.WriteFile(filepath.Join(cm.storePath, "ca.key"), keyPEM, 0600)
	return nil
}

// IssueAgentCert issues a leaf client certificate for an agent node.
func (cm *CertManager) IssueAgentCert(nodeName string) (certPEM, keyPEM []byte, err error) {
	cm.mu.RLock()
	caCert := cm.caCert
	caKey := cm.caKey
	cm.mu.RUnlock()

	if caCert == nil || caKey == nil {
		return nil, nil, fmt.Errorf("CA not initialised")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate agent key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"Sentinel"},
			CommonName:   nodeName,
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{nodeName},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("sign agent cert: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM, nil
}

// ValidateClientCert verifies that the presented client certificate is
// signed by our CA and is valid for client authentication.
func (cm *CertManager) ValidateClientCert(rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return fmt.Errorf("no client certificate provided")
	}
	block, _ := pem.Decode(rawCerts[0])
	if block == nil {
		return fmt.Errorf("failed to decode client cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse client cert: %w", err)
	}

	cm.mu.RLock()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cm.caCertPEM)
	cm.mu.RUnlock()

	opts := x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return fmt.Errorf("verify client cert: %w", err)
	}
	return nil
}

// ServerTLSConfig returns a tls.Config suitable for the gRPC server.
func (cm *CertManager) ServerTLSConfig(serverName string) (*tls.Config, error) {
	certPEM, keyPEM, err := cm.issueServerCert(serverName)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}

	cm.mu.RLock()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cm.caCertPEM)
	cm.mu.RUnlock()

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

func (cm *CertManager) issueServerCert(serverName string) (certPEM, keyPEM []byte, err error) {
	cm.mu.RLock()
	caCert := cm.caCert
	caKey := cm.caKey
	cm.mu.RUnlock()

	if caCert == nil || caKey == nil {
		return nil, nil, fmt.Errorf("CA not initialised")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"Sentinel"},
			CommonName:   serverName,
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{serverName, "localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM, nil
}

// RotateCA regenerates the CA (stub — future work will handle rollout).
func (cm *CertManager) RotateCA() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.generateAndStoreCAUnsafe()
}

// CACertPEM returns the CA certificate in PEM encoding.
func (cm *CertManager) CACertPEM() []byte {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return append([]byte(nil), cm.caCertPEM...)
}

// ---------------------------------------------------------------------------
// K8s secret persistence (lightweight — no client-go dependency).
// ---------------------------------------------------------------------------

func (cm *CertManager) k8sRequest(method, path string, body io.Reader, contentType string) (*http.Response, error) {
	token, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, err
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if port == "" {
		port = "443"
	}
	url := fmt.Sprintf("https://%s:%s%s", host, port, path)

	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	caCert, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCert)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}
	return client.Do(req)
}

func (cm *CertManager) loadFromK8sSecret() ([]byte, []byte, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/sentinel-mtls-ca", cm.namespace)
	resp, err := cm.k8sRequest("GET", path, nil, "")
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("secret GET status %d", resp.StatusCode)
	}

	var secret struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&secret); err != nil {
		return nil, nil, err
	}
	cert, _ := base64.StdEncoding.DecodeString(secret.Data["ca.crt"])
	key, _ := base64.StdEncoding.DecodeString(secret.Data["ca.key"])
	if len(cert) == 0 || len(key) == 0 {
		return nil, nil, fmt.Errorf("secret missing ca.crt or ca.key")
	}
	return cert, key, nil
}

func (cm *CertManager) saveToK8sSecret(certPEM, keyPEM []byte) error {
	payload := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]string{
			"name": "sentinel-mtls-ca",
		},
		"data": map[string]string{
			"ca.crt": base64.StdEncoding.EncodeToString(certPEM),
			"ca.key": base64.StdEncoding.EncodeToString(keyPEM),
		},
	}
	b, _ := json.Marshal(payload)

	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets", cm.namespace)
	resp, err := cm.k8sRequest("POST", path, bytes.NewReader(b), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		// Secret exists — patch it.
		patch := map[string]interface{}{
			"data": map[string]string{
				"ca.crt": base64.StdEncoding.EncodeToString(certPEM),
				"ca.key": base64.StdEncoding.EncodeToString(keyPEM),
			},
		}
		pb, _ := json.Marshal(patch)
		patchPath := fmt.Sprintf("/api/v1/namespaces/%s/secrets/sentinel-mtls-ca", cm.namespace)
		resp2, err := cm.k8sRequest("PATCH", patchPath, bytes.NewReader(pb), "application/merge-patch+json")
		if err != nil {
			return err
		}
		defer resp2.Body.Close()
		if resp2.StatusCode >= 300 {
			return fmt.Errorf("secret PATCH status %d", resp2.StatusCode)
		}
		return nil
	}

	if resp.StatusCode >= 300 {
		return fmt.Errorf("secret POST status %d", resp.StatusCode)
	}
	return nil
}
