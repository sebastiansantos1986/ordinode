package jamf

import (
	"context"
	"fmt"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// FileConnector is the Jamf source in file mode (MDM_JAMF_FILE or
// MDM_DEMO_DATA_DIR/jamf.json, docs/DEMO-DATA.md). The file holds one
// Jamf Pro API page of /api/v1/computers-inventory:
//
//	{"totalCount": 2, "results": [ {computer}, {computer} ]}
//
// (a bare array of computers is accepted too). Every record goes through
// the live connector's normalize, so the records match a live sync. The
// file is re-read on every Collect.
//
// FileConnector never makes a network request and has none of the Jamf
// write methods (DeployApp, UpsertPolicy, TriggerPatchPolicy, ...): the
// server wires Jamf deploys only for *Connector.
type FileConnector struct {
	path      string
	now       func() time.Time
	computers *connectors.Capability
}

var _ core.SourceConnector = (*FileConnector)(nil)

// NewFile returns a file connector for path (absolute; the file need not
// exist yet: a sync then fails until it does).
func NewFile(path string) (*FileConnector, error) {
	p, err := connectors.CheckSourceFilePath(path)
	if err != nil {
		return nil, fmt.Errorf("jamf: %w", err)
	}
	return &FileConnector{
		path:      p,
		now:       time.Now,
		computers: connectors.NewCapability("computers", "Computer inventory", "local file"),
	}, nil
}

// Path is the file the connector reads.
func (c *FileConnector) Path() string { return c.path }

// String names the file (there are no credentials).
func (c *FileConnector) String() string { return "jamf.FileConnector{" + c.path + "}" }

// Kind implements core.SourceConnector.
func (c *FileConnector) Kind() core.SourceKind { return core.SourceJamf }

// Label implements core.SourceConnector.
func (c *FileConnector) Label() string { return "Jamf Pro" + connectors.FileLabelSuffix }

// Collect implements core.SourceConnector: it reads and normalizes the file.
func (c *FileConnector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	prog := connectors.NewProgress(progress)
	c.computers.Begin()
	recs, mode, err := c.collect(ctx, prog)
	if err != nil {
		err = fmt.Errorf("Jamf file: %w", err)
		c.computers.Finish(core.SourceStateError, err.Error(), c.now())
		return nil, err
	}
	c.computers.SetSyncMode(mode)
	c.computers.Finish(core.SourceStateOK, "", c.now())
	return recs, nil
}

func (c *FileConnector) collect(ctx context.Context, prog *connectors.Progress) ([]core.SourceRecord, string, error) {
	top, mod, err := connectors.DecodeSourceFile(c.path)
	if err != nil {
		return nil, "", err
	}
	raws, ok, err := connectors.RawList(top, "results", "")
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", fmt.Errorf("%s has no \"results\" array", c.path)
	}
	records := make([]core.SourceRecord, 0, len(raws))
	for i, raw := range raws {
		if i%500 == 0 && ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		rec, v, err := normalize(raw)
		if err != nil {
			continue
		}
		c.computers.Observe(v)
		records = append(records, rec)
	}
	prog.Set("computers", "Computers "+connectors.FormatCount(len(records))+" from file")
	return records, connectors.FileSyncMode(c.path, mod), nil
}

// Capabilities implements core.SourceConnector.
func (c *FileConnector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.computers.Snapshot()}
}

// ExportState implements core.SourceConnector (no state).
func (c *FileConnector) ExportState() ([]byte, error) { return nil, nil }

// ImportState implements core.SourceConnector. State saved by a live
// connector is ignored.
func (c *FileConnector) ImportState([]byte) error { return nil }
