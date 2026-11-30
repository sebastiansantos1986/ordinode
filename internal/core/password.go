package core

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Password hashing parameters (OWASP 2023 recommendation for
// PBKDF2-HMAC-SHA256).
const (
	PasswordHashScheme = "pbkdf2-sha256"
	// PasswordIterations is the PBKDF2 iteration count of new hashes.
	PasswordIterations = 600_000
	passwordSaltLen    = 16
	passwordKeyLen     = 32
	// maxPasswordIterations bounds what VerifyPassword accepts from a
	// stored hash (protects against a corrupted / hostile row).
	maxPasswordIterations = 10_000_000

	MinPasswordLength = 12  // characters (Unicode code points)
	MaxPasswordLength = 256 // characters
	MinUsernameLength = 3
	MaxUsernameLength = 64
)

var usernameRe = regexp.MustCompile(`^[a-z0-9._@-]+$`)

// NormalizeUsername trims and lowercases s and checks it: 3–64 characters
// of [a-z0-9._@-]. Invalid -> ErrInvalid.
func NormalizeUsername(s string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(s))
	if len(u) < MinUsernameLength || len(u) > MaxUsernameLength {
		return "", fmt.Errorf("username must be %d to %d characters: %w", MinUsernameLength, MaxUsernameLength, ErrInvalid)
	}
	if !usernameRe.MatchString(u) {
		return "", fmt.Errorf("username may only contain a-z, 0-9 and . _ @ -: %w", ErrInvalid)
	}
	return u, nil
}

// ValidatePassword checks the password policy: 12 to 256 characters and
// not equal to the username (compared case-insensitively). Invalid ->
// ErrInvalid.
func ValidatePassword(username, password string) error {
	if !utf8.ValidString(password) {
		return fmt.Errorf("password is not valid UTF-8: %w", ErrInvalid)
	}
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters: %w", MinPasswordLength, ErrInvalid)
	}
	if n > MaxPasswordLength {
		return fmt.Errorf("password must be at most %d characters: %w", MaxPasswordLength, ErrInvalid)
	}
	if username != "" && strings.EqualFold(strings.TrimSpace(password), strings.TrimSpace(username)) {
		return fmt.Errorf("password must not be the username: %w", ErrInvalid)
	}
	return nil
}

// HashPassword derives a PBKDF2-HMAC-SHA256 hash of password with a fresh
// 16-byte random salt and a 32-byte key, encoded as
// "pbkdf2-sha256$<iterations>$<b64 salt>$<b64 key>" (standard base64
// without padding). iterations <= 0 means PasswordIterations.
func HashPassword(password string, iterations int) (string, error) {
	if iterations <= 0 {
		iterations = PasswordIterations
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password hash: salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, passwordKeyLen)
	if err != nil {
		return "", fmt.Errorf("password hash: %w", err)
	}
	enc := base64.RawStdEncoding
	return PasswordHashScheme + "$" + strconv.Itoa(iterations) + "$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key), nil
}

// parsedHash is a decoded HashPassword string.
type parsedHash struct {
	iterations int
	salt, key  []byte
}

func parsePasswordHash(encoded string) (parsedHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != PasswordHashScheme {
		return parsedHash{}, fmt.Errorf("password hash: unknown format: %w", ErrInvalid)
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > maxPasswordIterations || parts[1] != strconv.Itoa(iter) {
		return parsedHash{}, fmt.Errorf("password hash: bad iteration count: %w", ErrInvalid)
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return parsedHash{}, fmt.Errorf("password hash: bad salt: %w", ErrInvalid)
	}
	key, err := enc.DecodeString(parts[3])
	if err != nil || len(key) < 16 {
		return parsedHash{}, fmt.Errorf("password hash: bad key: %w", ErrInvalid)
	}
	return parsedHash{iterations: iter, salt: salt, key: key}, nil
}

// VerifyPassword reports whether password matches the encoded hash. The
// derived key is compared in constant time. A malformed hash returns
// (false, error wrapping ErrInvalid).
func VerifyPassword(encoded, password string) (bool, error) {
	ph, err := parsePasswordHash(encoded)
	if err != nil {
		return false, err
	}
	key, err := pbkdf2.Key(sha256.New, password, ph.salt, ph.iterations, len(ph.key))
	if err != nil {
		return false, fmt.Errorf("password hash: %w", err)
	}
	return subtle.ConstantTimeCompare(key, ph.key) == 1, nil
}
