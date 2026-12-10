package demodata

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// File names in the demo data directory (MDM_DEMO_DATA_DIR).
const (
	JamfFile        = "jamf.json"
	IntuneFile      = "intune.json"
	CrowdStrikeFile = "crowdstrike.json"
	MetaFile        = "demo-meta.json"
)

// ReadMeta reads dir/demo-meta.json (nil, nil when absent).
func ReadMeta(dir string) (*Meta, error) {
	b, err := os.ReadFile(filepath.Join(dir, MetaFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", MetaFile, err)
	}
	return &m, nil
}

// WriteDir writes the three source files and demo-meta.json into dir.
// Each file is written to a temporary file and renamed into place, so a
// server sync never reads a half-written file. Files are world-readable
// (0644): the server container runs as an unprivileged user.
func WriteDir(dir string, out *Output) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	meta, err := json.MarshalIndent(out.Meta, "", "  ")
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{JamfFile, out.Jamf}, {IntuneFile, out.Intune}, {CrowdStrikeFile, out.CrowdStrike}, {MetaFile, append(meta, '\n')}} {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data); err != nil {
			return err
		}
	}
	return nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	return os.Rename(name, path)
}
