package agentapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// The macOS agent builds its CSR by hand (agents/macos/OrdinodeAgent/
// Sources/AgentIdentity.swift, buildCSR) because Security.framework has no
// CSR API. These helpers mirror that Swift code byte for byte so the layout
// is checked against ParseCSR here (Swift cannot be compiled in CI).

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func derTLV(tag byte, content []byte) []byte {
	return append(append([]byte{tag}, derLen(len(content))...), content...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func swiftStyleCSR(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	oidCommonName := []byte{0x06, 0x03, 0x55, 0x04, 0x03}
	oidECPublicKey := []byte{0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}
	oidPrime256v1 := []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	oidECDSAWithSHA256 := []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}
	point := elliptic.Marshal(elliptic.P256(), key.X, key.Y) //nolint:staticcheck // same 04||X||Y as SecKeyCopyExternalRepresentation
	subject := derTLV(0x30, derTLV(0x31, derTLV(0x30, cat(oidCommonName, derTLV(0x0C, []byte("ordinode-agent-request"))))))
	spki := derTLV(0x30, cat(derTLV(0x30, cat(oidECPublicKey, oidPrime256v1)), derTLV(0x03, cat([]byte{0}, point))))
	info := derTLV(0x30, cat([]byte{0x02, 0x01, 0x00}, subject, spki, []byte{0xA0, 0x00}))
	digest := sha256.Sum256(info) // .ecdsaSignatureMessageX962SHA256 hashes the message
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return derTLV(0x30, cat(info, derTLV(0x30, oidECDSAWithSHA256), derTLV(0x03, cat([]byte{0}, sig))))
}

func TestSwiftCSRLayoutAccepted(t *testing.T) {
	key := testutil.ECKey(t)
	csr, err := ParseCSR(swiftStyleCSR(t, key))
	if err != nil {
		t.Fatalf("hand-built CSR rejected: %v", err)
	}
	if !csr.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) || csr.Subject.CommonName != "ordinode-agent-request" {
		t.Fatalf("csr = %+v", csr.Subject)
	}
	// It goes through a real enrollment too.
	e := newEnv(t)
	req := enrollReq(e.token(enrollTokenReq()), agentKey{key: key}, "macos", "C02SWIFT001")
	req.CSR = swiftStyleCSR(t, key)
	if _, err := e.svc.Enroll(bg, req); err != nil {
		t.Fatal(err)
	}
}
