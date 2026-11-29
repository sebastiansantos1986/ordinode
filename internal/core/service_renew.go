package core

import (
	"context"
	"crypto/x509"
)

// RenewCertificate is a placeholder; the core fix agent implements it.
func (s *enrollmentService) RenewCertificate(ctx context.Context, platform Platform, oldFingerprint string, newCert *x509.Certificate) (*Device, error) {
	return nil, ErrNotImplemented
}
