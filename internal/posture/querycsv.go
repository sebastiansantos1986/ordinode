package posture

import (
	"context"
	"encoding/csv"
	"io"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// QueryCSVColumns is the header of a query result export (also the
// Power BI feed): one row per matching device, with each source's OS
// version and last check-in side by side.
var QueryCSVColumns = []string{"Computer", "Serial number", "Platform", "User", "OS", "OS version",
	"Intune OS version", "CrowdStrike OS version", "Jamf OS version",
	"Last seen", "Intune last check-in", "CrowdStrike last seen", "Jamf last check-in", "Intune compliance", "Risk level"}

// WriteQueryCSV runs a fleet query over devices and writes every match.
func WriteQueryCSV(ctx context.Context, devices []core.FleetDevice, src string, now time.Time, loc *time.Location, w io.Writer) error {
	q, err := query.ParseContext(ctx, src)
	if err != nil {
		return err
	}
	idx, err := query.RunContext(ctx, q, devices, now)
	if err != nil {
		return err
	}
	if loc == nil {
		loc = time.UTC
	}
	ts := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.In(loc).Format("2006-01-02 15:04")
	}
	src2 := func(d *core.FleetDevice, k core.SourceKind) (string, string) {
		p, ok := d.Sources[k]
		if !ok {
			return "", ""
		}
		return p.OSVersion, ts(p.LastCheckIn)
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(QueryCSVColumns); err != nil {
		return err
	}
	for _, i := range idx {
		d := &devices[i]
		iv, it := src2(d, core.SourceIntune)
		cv, ct := src2(d, core.SourceCrowdStrike)
		jv, jt := src2(d, core.SourceJamf)
		user := d.User.Email
		if user == "" {
			user = d.User.Name
		}
		row := []string{d.Hostname, d.SerialNumber, platformLabel(d.Platform), user, d.OS.Name, d.OS.Version,
			iv, cv, jv, ts(d.LastCheckIn), it, ct, jt, d.Compliance, d.RiskLevel}
		for k := range row {
			row[k] = NeutralizeCSVCell(strings.TrimSpace(row[k]))
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
