package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestNewCertManager_GeneratesCA(t *testing.T) {
	tmp := t.TempDir()
	cm, err := NewCertManager(tmp, "default")
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}
	if cm.caCert == nil {
		t.Fatal("CA cert not generated")
	}
	if _, err := os.Stat(filepath.Join(tmp, "ca.crt")); err != nil {
		t.Fatalf("ca.crt not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "ca.key")); err != nil {
		t.Fatalf("ca.key not written: %v", err)
	}
}

func TestIssueAgentCert(t *testing.T) {
	tmp := t.TempDir()
	cm, err := NewCertManager(tmp, "default")
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}

	certPEM, keyPEM, err := cm.IssueAgentCert("node-1")
	if err != nil {
		t.Fatalf("IssueAgentCert: %v", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode issued cert")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cm.CACertPEM())
	opts := x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		t.Fatalf("verify issued cert against CA: %v", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Fatal("failed to decode issued key")
	}
	if _, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err != nil {
		t.Fatalf("parse issued key: %v", err)
	}
}

func TestValidateClientCert(t *testing.T) {
	tmp := t.TempDir()
	cm, err := NewCertManager(tmp, "default")
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}

	certPEM, _, err := cm.IssueAgentCert("node-1")
	if err != nil {
		t.Fatalf("IssueAgentCert: %v", err)
	}

	if err := cm.ValidateClientCert([][]byte{certPEM}); err != nil {
		t.Fatalf("ValidateClientCert valid: %v", err)
	}
	if err := cm.ValidateClientCert([][]byte{}); err == nil {
		t.Fatal("expected error for empty cert list")
	}
	if err := cm.ValidateClientCert([][]byte{[]byte("not-a-cert")}); err == nil {
		t.Fatal("expected error for garbage cert")
	}
}

func TestRotateCA(t *testing.T) {
	tmp := t.TempDir()
	cm, err := NewCertManager(tmp, "default")
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}
	oldPEM := string(cm.CACertPEM())

	if err := cm.RotateCA(); err != nil {
		t.Fatalf("RotateCA: %v", err)
	}
	if string(cm.CACertPEM()) == oldPEM {
		t.Fatal("CA did not change after rotation")
	}
}

func TestServerTLSConfig(t *testing.T) {
	tmp := t.TempDir()
	cm, err := NewCertManager(tmp, "default")
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}
	tlsCfg, err := cm.ServerTLSConfig("sentinel-control-plane")
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if len(tlsCfg.Certificates) == 0 {
		t.Fatal("server cert missing")
	}
	if tlsCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected RequireAndVerifyClientCert")
	}
}
