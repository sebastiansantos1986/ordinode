package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
)

// IDGenerator produces entity IDs. Services take one so tests can be
// deterministic.
type IDGenerator interface {
	NewID() string
}

// RandomIDs is the production IDGenerator (random UUIDv4).
type RandomIDs struct{}

// NewID implements IDGenerator.
func (RandomIDs) NewID() string { return NewID() }

// NewID returns a random RFC 4122 version 4 UUID in canonical lowercase form,
// e.g. "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b". All entity IDs (devices,
// commands, profiles, tokens, ...) are such strings. The Apple CommandUUID
// sent to a device is Command.ID verbatim (Apple treats it as opaque).
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("core.NewID: crypto/rand failed: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// RandomSecret returns a URL-safe (base64url, no padding) random secret
// built from 32 bytes of crypto/rand. Used for API tokens and enrollment
// tokens. Output is 43 characters and contains only [A-Za-z0-9_-].
func RandomSecret() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("core.RandomSecret: crypto/rand failed: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// HashSecret returns the lowercase hex SHA-256 of secret. Stores persist only
// this hash for API tokens and enrollment tokens.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CertFingerprint returns the lowercase hex SHA-256 of a certificate's DER
// bytes (cert.Raw). This is THE device identity key used across the code
// base (Device.CertFingerprint, Certificate.Fingerprint, lookups).
// Windows WAP documents additionally need SHA-1 thumbprints; those are
// computed locally by internal/windows/enroll and never stored.
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SerialString renders a certificate serial number the way it is stored:
// lowercase hex without leading zeros or separators (big.Int.Text(16)).
func SerialString(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return serial.Text(16)
}
