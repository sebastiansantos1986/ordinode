package commands

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// mobileConfigDict returns the top-level dict of a .mobileconfig: an XML
// plist, or a CMS SignedData (DER/BER) whose encapsulated content is one.
func mobileConfigDict(b []byte) (map[string]any, error) {
	t := bytes.TrimLeft(bytes.TrimPrefix(b, utf8BOM), " \t\r\n")
	if len(t) == 0 {
		return nil, fmt.Errorf("commands: empty mobileconfig: %w", core.ErrInvalid)
	}
	switch {
	case t[0] == '<':
		return decodeDict("mobileconfig", t)
	case bytes.HasPrefix(t, []byte("bplist")):
		return nil, fmt.Errorf("commands: binary plist mobileconfig not supported: %w", core.ErrInvalid)
	case t[0] == 0x30: // ASN.1 SEQUENCE: CMS ContentInfo
		sd, err := cms.Parse(t)
		if err != nil {
			if errors.Is(err, errors.ErrUnsupported) {
				return nil, fmt.Errorf("commands: signed mobileconfig: %w", err)
			}
			return nil, fmt.Errorf("commands: signed mobileconfig: %w: %w", core.ErrInvalid, err)
		}
		if len(sd.Content) == 0 {
			return nil, fmt.Errorf("commands: signed mobileconfig has no content: %w", core.ErrInvalid)
		}
		return decodeDict("signed mobileconfig content", sd.Content)
	}
	return nil, fmt.Errorf("commands: mobileconfig is neither an XML plist nor CMS: %w", core.ErrInvalid)
}

// ProfileIdentifier returns the top-level PayloadIdentifier of a
// .mobileconfig (XML plist, or CMS SignedData wrapping one). Errors wrap
// core.ErrInvalid.
func ProfileIdentifier(mobileconfig []byte) (string, error) {
	m, err := mobileConfigDict(mobileconfig)
	if err != nil {
		return "", err
	}
	id, _ := m["PayloadIdentifier"].(string)
	if id == "" {
		return "", fmt.Errorf("commands: mobileconfig has no PayloadIdentifier: %w", core.ErrInvalid)
	}
	return id, nil
}

// validateMobileConfig checks PayloadType == "Configuration" and a
// non-empty PayloadIdentifier, returning the identifier.
func validateMobileConfig(mobileconfig []byte) (string, error) {
	m, err := mobileConfigDict(mobileconfig)
	if err != nil {
		return "", err
	}
	return validateMobileConfigDict(m)
}

func validateMobileConfigDict(m map[string]any) (string, error) {
	if pt, _ := m["PayloadType"].(string); pt != "Configuration" {
		return "", fmt.Errorf("commands: mobileconfig PayloadType is %q, want \"Configuration\": %w", pt, core.ErrInvalid)
	}
	id, _ := m["PayloadIdentifier"].(string)
	if id == "" {
		return "", fmt.Errorf("commands: mobileconfig has no PayloadIdentifier: %w", core.ErrInvalid)
	}
	return id, nil
}
