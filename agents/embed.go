// Package agents embeds the Ordinode Agent files the server hands out at
// /agent/download/ (the macOS script agent and the Windows PowerShell kit).
package agents

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"path"
	"time"
)

//go:embed macos/ordinode-agent.sh windows/OrdinodeAgent.ps1 windows/Install-OrdinodeAgent.ps1 windows/Uninstall-OrdinodeAgent.ps1 windows/Test-OrdinodeAgent.ps1 windows/Show-OrdinodePopup.ps1 windows/README.md
var files embed.FS

// MacOSScript returns the macOS agent script.
func MacOSScript() []byte {
	b, _ := files.ReadFile("macos/ordinode-agent.sh")
	return b
}

// SHA256 returns the lowercase hex SHA-256 of b.
func SHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// WindowsKit returns a zip of the Windows agent files plus extra files
// (name -> content, e.g. the server CA certificate).
func WindowsKit(extra map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mod := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	add := func(name string, data []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "Ordinode-Agent-Windows/" + name, Method: zip.Deflate, Modified: mod})
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	err := fs.WalkDir(files, "windows", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		return add(path.Base(p), b)
	})
	if err != nil {
		return nil, err
	}
	for name, b := range extra {
		if err := add(name, b); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
