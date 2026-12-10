package connectors

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// File sources (docs/DEMO-DATA.md). A file source reads a local JSON file
// holding the API-shaped payloads one vendor API would return (Jamf
// computers-inventory results, Graph managedDevices, Falcon hosts /
// Discover applications / Spotlight vulnerabilities) and normalizes them
// with the same code as the live connector. It never opens a network
// connection, and the file connectors deliberately implement none of the
// write interfaces (core.AppDeployer, core.WindowsAppDeployer,
// core.ComplianceDeployer, core.IntuneBaselines, the app patching
// deployers): Jamf deploys and Intune writes are impossible in file mode.

// MaxSourceFileBytes caps one source file (the live connectors cap HTTP
// bodies at 512 MiB too).
const MaxSourceFileBytes = 512 << 20

// FileLabelSuffix is appended to a file source's label, so the console
// shows at a glance that a source is not the live API.
const FileLabelSuffix = " (file)"

// CheckSourceFilePath validates a configured file source path (non-empty,
// absolute after cleaning).
func CheckSourceFilePath(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "", fmt.Errorf("%w: file source: a path is required", core.ErrInvalid)
	}
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%w: file source: %q must be an absolute path", core.ErrInvalid, path)
	}
	return p, nil
}

// ReadSourceFile reads a file source (re-read on every sync). It refuses
// directories and files larger than MaxSourceFileBytes. The path is not a
// secret and may appear in the error.
func ReadSourceFile(path string) ([]byte, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, time.Time{}, fmt.Errorf("file %s does not exist (run the demo data generator, docs/DEMO-DATA.md)", path)
		}
		return nil, time.Time{}, fmt.Errorf("file %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("file %s: %w", path, err)
	}
	if st.IsDir() {
		return nil, time.Time{}, fmt.Errorf("file %s is a directory", path)
	}
	if st.Size() > MaxSourceFileBytes {
		return nil, time.Time{}, fmt.Errorf("file %s is larger than %d MiB", path, MaxSourceFileBytes>>20)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSourceFileBytes+1))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("file %s: %w", path, err)
	}
	if len(b) > MaxSourceFileBytes {
		return nil, time.Time{}, fmt.Errorf("file %s is larger than %d MiB", path, MaxSourceFileBytes>>20)
	}
	return b, st.ModTime(), nil
}

// DecodeSourceFile reads path and decodes its top-level JSON object into
// named raw members. A top-level array is returned under the key "" (a
// bare list of records).
func DecodeSourceFile(path string) (map[string]json.RawMessage, time.Time, error) {
	b, mod, err := ReadSourceFile(path)
	if err != nil {
		return nil, mod, err
	}
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(trimmed, "[") {
		return map[string]json.RawMessage{"": json.RawMessage(trimmed)}, mod, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil || top == nil {
		return nil, mod, fmt.Errorf("file %s is not a JSON object", path)
	}
	return top, mod, nil
}

// RawList decodes a JSON array member (nil, false when absent or null).
func RawList(top map[string]json.RawMessage, keys ...string) ([]json.RawMessage, bool, error) {
	for _, k := range keys {
		raw, ok := top[k]
		if !ok || string(raw) == "null" {
			continue
		}
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			label := k
			if label == "" {
				label = "top-level array"
			}
			return nil, true, fmt.Errorf("%q is not a JSON array", label)
		}
		return list, true, nil
	}
	return nil, false, nil
}

// FileSyncMode is the capability sync mode text of a file source.
func FileSyncMode(path string, mod time.Time) string {
	return "file " + filepath.Base(path) + ", modified " + mod.UTC().Format(time.RFC3339)
}
