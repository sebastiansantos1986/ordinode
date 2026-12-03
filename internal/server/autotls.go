package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"crypto/tls"
)

// tlsIssuer issues the server certificate for MDM_TLS_AUTO.
type tlsIssuer interface {
	IssueTLSServer(ctx context.Context, hosts []string) (tls.Certificate, error)
}

// autoTLSCert reuses the server certificate saved in dataDir/tls while it
// is valid for host for at least 30 more days, so browsers that accepted it
// once are not asked again after every restart. Otherwise it issues a new
// one and saves it (cert and key, 0600).
func autoTLSCert(ctx context.Context, ca tlsIssuer, dataDir, host string) (tls.Certificate, error) {
	dir := filepath.Join(dataDir, "tls")
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if dataDir != "" {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && leaf.VerifyHostname(host) == nil {
				return c, nil
			}
		}
	}
	c, err := ca.IssueTLSServer(ctx, []string{host})
	if err != nil {
		return tls.Certificate{}, err
	}
	if dataDir == "" {
		return c, nil
	}
	if err := saveTLS(dir, certPath, keyPath, c); err != nil {
		slog.Warn("tls_auto: could not save the server certificate; a new one is issued on every restart", "err", err)
	}
	return c, nil
}

func saveTLS(dir, certPath, keyPath string, c tls.Certificate) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var certPEM []byte
	for _, der := range c.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(certPath, slices.Clip(certPEM), 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
