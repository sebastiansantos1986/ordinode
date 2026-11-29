package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
)

// LoadOrCreate loads Dir/ca.crt + Dir/ca.key, or creates and writes them if
// both are absent. Exactly one present -> error.
func LoadOrCreate(cfg Config, store CertStore) (*LocalCA, error) {
	if cfg.Dir == "" {
		return nil, invalid("Config.Dir is required")
	}
	cfg = withDefaults(cfg)
	if cfg.KeyBits < MinKeyBits {
		return nil, invalid("KeyBits %d below minimum %d", cfg.KeyBits, MinKeyBits)
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("pki: create CA dir: %w", err)
	}
	certPath := filepath.Join(cfg.Dir, CertFileName)
	keyPath := filepath.Join(cfg.Dir, KeyFileName)
	certExists, err := exists(certPath)
	if err != nil {
		return nil, err
	}
	keyExists, err := exists(keyPath)
	if err != nil {
		return nil, err
	}
	switch {
	case certExists && keyExists:
		if err := checkKeyPermissions(keyPath, cfg.Log); err != nil {
			return nil, err
		}
		cert, key, err := loadFiles(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		return New(cert, key, store, cfg), nil
	case certExists != keyExists:
		return nil, fmt.Errorf("%w (dir %s)", ErrCAFilesIncomplete, cfg.Dir)
	}

	cert, key, err := createCA(cfg)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	// Key first: if we crash in between, the operator gets
	// ErrCAFilesIncomplete instead of a cert without its key being silently
	// replaced.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	return New(cert, key, store, cfg), nil
}

// checkKeyPermissions refuses a world-readable CA key and warns when group
// or other have any permission on it. Skipped on Windows (no POSIX modes).
func checkKeyPermissions(keyPath string, log *slog.Logger) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		return fmt.Errorf("pki: stat %s: %w", keyPath, err)
	}
	perm := fi.Mode().Perm()
	if perm&0o004 != 0 {
		return fmt.Errorf("pki: CA key %s is world-readable (mode %04o); run chmod 600 %s", keyPath, perm, keyPath)
	}
	if perm&0o077 != 0 {
		log.Warn("pki: CA key is accessible by group/other; chmod 600 recommended",
			"path", keyPath, "mode", fmt.Sprintf("%04o", perm))
	}
	return nil
}

func exists(p string) (bool, error) {
	_, err := os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("pki: stat %s: %w", p, err)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("pki: write %s: %w", path, err)
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("pki: chmod %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("pki: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("pki: sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("pki: close %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return fmt.Errorf("pki: rename %s: %w", path, err)
	}
	return nil
}

func createCA(cfg Config) (*x509.Certificate, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, cfg.KeyBits)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	now := cfg.Clock.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cfg.CommonName, Organization: []string{cfg.Organization}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: parse CA certificate: %w", err)
	}
	return cert, key, nil
}

func loadFiles(certPath, keyPath string) (*x509.Certificate, *rsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: read CA key: %w", err)
	}
	return ParseCAPEM(certPEM, keyPEM)
}

// ParseCAPEM parses a PEM CA certificate ("CERTIFICATE"; the first block of
// that type is used) and its RSA key ("PRIVATE KEY" PKCS#8 or "RSA PRIVATE
// KEY" PKCS#1) and checks that they belong together and that the
// certificate is a CA.
func ParseCAPEM(certPEM, keyPEM []byte) (*x509.Certificate, *rsa.PrivateKey, error) {
	var cert *x509.Certificate
	for rest := certPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, invalid("parse CA certificate: %v", err)
		}
		cert = c
		break
	}
	if cert == nil {
		return nil, nil, invalid("no CERTIFICATE PEM block in CA cert file")
	}
	var key *rsa.PrivateKey
	for rest := keyPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, nil, invalid("parse CA key: %v", err)
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, nil, invalid("CA key is %T, need RSA", k)
			}
			key = rk
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
			if err != nil {
				return nil, nil, invalid("parse CA key: %v", err)
			}
			key = k
		default:
			continue
		}
		break
	}
	if key == nil {
		return nil, nil, invalid("no PRIVATE KEY / RSA PRIVATE KEY PEM block in CA key file")
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, invalid("CA key does not match CA certificate")
	}
	if !cert.IsCA {
		return nil, nil, invalid("CA certificate is not a CA (basicConstraints)")
	}
	return cert, key, nil
}
