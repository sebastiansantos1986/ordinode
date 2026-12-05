package core

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func testKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func TestSecretSealer(t *testing.T) {
	if s, err := ParseSecretKeys(""); s != nil || err != nil {
		t.Fatalf("empty: %v %v", s, err)
	}
	for _, bad := range []string{"nokey", "a:" + base64.StdEncoding.EncodeToString([]byte("short")), "a b:" + testKey(1), "a:" + testKey(1) + ",a:" + testKey(2), "a:!!!"} {
		if _, err := ParseSecretKeys(bad); err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), testKey(1)) {
			t.Errorf("error leaks the key: %v", err)
		}
	}
	old, err := ParseSecretKeys("k1:" + testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	v, err := old.Seal([]byte("ABCD-EFGH"), []byte("dev1/lock1"))
	if err != nil || v.KeyID != "k1" || bytes.Contains(v.Ciphertext, []byte("ABCD")) {
		t.Fatalf("seal: %+v %v", v, err)
	}
	if p, reseal, err := old.Open(v, []byte("dev1/lock1")); err != nil || reseal || string(p) != "ABCD-EFGH" {
		t.Fatalf("open: %q %v %v", p, reseal, err)
	}
	if _, _, err := old.Open(v, []byte("dev2/lock1")); err == nil {
		t.Fatal("opened with the wrong AAD")
	}
	// Rotation: new key first, old key still opens, asks to re-seal.
	rot, _ := ParseSecretKeys("k2:" + testKey(2) + ", k1:" + testKey(1))
	if p, reseal, err := rot.Open(v, []byte("dev1/lock1")); err != nil || !reseal || string(p) != "ABCD-EFGH" {
		t.Fatalf("rotated open: %q %v %v", p, reseal, err)
	}
	if v2, _ := rot.Seal([]byte("x"), nil); v2.KeyID != "k2" || rot.CurrentKeyID() != "k2" {
		t.Fatalf("current key = %s", v2.KeyID)
	}
	only2, _ := ParseSecretKeys("k2:" + testKey(2))
	if _, _, err := only2.Open(v, []byte("dev1/lock1")); !errors.Is(err, ErrSecretKeyUnknown) {
		t.Fatalf("unknown key: %v", err)
	}
}
