package appcatalog

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
)

// LoadSigned loads a catalog refreshed from Ordinode's repository
// (catalog.json + catalog.json.sig, the base64 Ed25519 signature of the
// exact file bytes). It is accepted only when one of keys verifies the
// signature, and only when it is not older than the catalog it replaces
// (minUpdated, YYYY-MM-DD; "" = no floor), so an old catalog with a
// withdrawn entry cannot be replayed.
//
// Not wired yet: the server uses the embedded catalog. The refresh job and
// the release key are phase 3b (docs/plans/app-patching.md, "Catalog
// distribution").
func LoadSigned(data []byte, sigB64 string, keys []ed25519.PublicKey, minUpdated string) (*Catalog, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, invalidf("catalog signature is not a base64 Ed25519 signature")
	}
	ok := false
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, data, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, invalidf("catalog signature does not verify with a trusted key")
	}
	c, err := Load(data)
	if err != nil {
		return nil, err
	}
	if minUpdated != "" && c.Updated < minUpdated {
		return nil, invalidf("catalog of %s is older than the current one (%s)", c.Updated, minUpdated)
	}
	return c, nil
}
