package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// SecretSealer encrypts small server-side secrets stored in the database
// (today: remote lock unlock codes) with AES-256-GCM. Keys come from
// configuration (MDM_SECRETS_KEYS = "id1:base64key,id2:base64key"); the
// first key is current and seals new values, every listed key can open old
// ones, so a key is rotated by putting the new key first and keeping the old
// one until values were re-sealed (Open reports when to re-seal).
//
// The caller binds a value to its context with aad (e.g. device ID + lock
// ID) so a sealed value cannot be moved to another record.
type SecretSealer struct {
	keys []sealKey // keys[0] is current
}

type sealKey struct {
	id   string
	aead cipher.AEAD
}

// SealedSecret is the stored form of a sealed value.
type SealedSecret struct {
	KeyID      string `json:"key_id"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

var secretKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// ErrSecretKeyUnknown: the value was sealed with a key that is not configured.
var ErrSecretKeyUnknown = errors.New("secret sealed with a key that is not configured")

// ParseSecretKeys parses "id:base64key,id2:base64key" (standard or URL
// base64, 32-byte keys). "" returns nil, nil (no encryption configured).
// Errors never contain key material.
func ParseSecretKeys(spec string) (*SecretSealer, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	s := &SecretSealer{}
	seen := map[string]bool{}
	for i, part := range strings.Split(spec, ",") {
		id, b64, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok || !secretKeyIDRe.MatchString(id) {
			return nil, fmt.Errorf("secrets keys: entry %d: want id:base64key with id of 1-32 letters, digits, _ or -", i+1)
		}
		if seen[id] {
			return nil, fmt.Errorf("secrets keys: key id %q appears twice", id)
		}
		seen[id] = true
		var raw []byte
		var err error
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if raw, err = enc.DecodeString(b64); err == nil {
				break
			}
		}
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("secrets keys: key %q must be 32 random bytes in base64 (e.g. openssl rand -base64 32)", id)
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, fmt.Errorf("secrets keys: key %q: %v", id, err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("secrets keys: key %q: %v", id, err)
		}
		s.keys = append(s.keys, sealKey{id: id, aead: aead})
	}
	return s, nil
}

// CurrentKeyID is the ID of the key that seals new values.
func (s *SecretSealer) CurrentKeyID() string { return s.keys[0].id }

// Seal encrypts plaintext with the current key.
func (s *SecretSealer) Seal(plaintext, aad []byte) (*SealedSecret, error) {
	k := s.keys[0]
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &SealedSecret{KeyID: k.id, Nonce: nonce, Ciphertext: k.aead.Seal(nil, nonce, plaintext, aad)}, nil
}

// Open decrypts v with the key it names. reseal is true when v was sealed
// with an older key (the caller should Seal again and store the result).
func (s *SecretSealer) Open(v *SealedSecret, aad []byte) (plaintext []byte, reseal bool, err error) {
	if v == nil {
		return nil, false, errors.New("no sealed value")
	}
	for i, k := range s.keys {
		if k.id != v.KeyID {
			continue
		}
		if len(v.Nonce) != k.aead.NonceSize() {
			return nil, false, errors.New("sealed value: bad nonce")
		}
		p, err := k.aead.Open(nil, v.Nonce, v.Ciphertext, aad)
		if err != nil {
			return nil, false, errors.New("sealed value: authentication failed")
		}
		return p, i != 0, nil
	}
	return nil, false, fmt.Errorf("key %q: %w", v.KeyID, ErrSecretKeyUnknown)
}
