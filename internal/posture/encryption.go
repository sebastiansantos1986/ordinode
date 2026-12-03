package posture

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Encryption statuses of a device.
const (
	EncEncrypted    = "encrypted"
	EncNotEncrypted = "not_encrypted"
	EncInProgress   = "in_progress" // FileVault encrypting / decrypting
	EncUnknown      = "unknown"
)

// EncryptionQuery filters the encryption list.
type EncryptionQuery struct {
	Status   string // "" | encrypted | not_encrypted | in_progress | unknown | disagree
	Platform string // "" | windows | macos
	Source   string // "" | jamf | intune : only devices that source reports
	Search   string // name, user or serial contains
	Offset   int
	Limit    int // 0 -> 100, max 1000
}

// EncryptionSourceView is one source's view of a device.
type EncryptionSourceView struct {
	State       string     `json:"state"` // encrypted | not_encrypted | encrypting | decrypting | ""
	LastCheckIn *time.Time `json:"last_check_in,omitempty"`
}

// EncryptionRow is one device.
type EncryptionRow struct {
	DeviceID string                                   `json:"device_id"`
	Computer string                                   `json:"computer"`
	Serial   string                                   `json:"serial,omitempty"`
	Platform string                                   `json:"platform"`
	OS       string                                   `json:"os,omitempty"`
	User     string                                   `json:"user,omitempty"`
	Status   string                                   `json:"status"`
	Method   string                                   `json:"method"` // FileVault | BitLocker
	Disagree bool                                     `json:"disagree"`
	Sources  map[core.SourceKind]EncryptionSourceView `json:"sources"`
	LastSeen *time.Time                               `json:"last_seen,omitempty"`
}

// EncryptionCounts tallies devices by status.
type EncryptionCounts struct {
	Total        int      `json:"total"`
	Encrypted    int      `json:"encrypted"`
	NotEncrypted int      `json:"not_encrypted"`
	InProgress   int      `json:"in_progress"`
	Unknown      int      `json:"unknown"`
	Disagree     int      `json:"disagree"`
	Pct          *float64 `json:"pct"` // encrypted / (total - unknown)
}

func (c *EncryptionCounts) add(r EncryptionRow) {
	c.Total++
	switch r.Status {
	case EncEncrypted:
		c.Encrypted++
	case EncNotEncrypted:
		c.NotEncrypted++
	case EncInProgress:
		c.InProgress++
	default:
		c.Unknown++
	}
	if r.Disagree {
		c.Disagree++
	}
}

func (c *EncryptionCounts) finish() {
	if known := c.Total - c.Unknown; known > 0 {
		p := float64(c.Encrypted) * 100 / float64(known)
		p = float64(int(p*10+0.5)) / 10
		c.Pct = &p
	}
}

// EncryptionResult is the Encryption page.
type EncryptionResult struct {
	All        EncryptionCounts                      `json:"all"`
	ByPlatform map[string]*EncryptionCounts          `json:"by_platform"`
	BySource   map[core.SourceKind]*EncryptionCounts `json:"by_source"` // what each source says (its own devices)
	Total      int                                   `json:"total"`     // rows matching the filter
	Rows       []EncryptionRow                       `json:"rows"`
	Offset     int                                   `json:"offset"`
	// GeneratedAt is when the fleet data was last rebuilt from the sources.
	GeneratedAt time.Time `json:"generated_at"`
	Limit       int       `json:"limit"`
}

func stateOf(p core.SourcePresence) string {
	if p.EncryptionState != "" {
		return p.EncryptionState
	}
	if p.Encrypted != nil {
		if *p.Encrypted {
			return "encrypted"
		}
		return "not_encrypted"
	}
	return ""
}

func encryptionRow(d *core.FleetDevice) EncryptionRow {
	r := EncryptionRow{DeviceID: d.ID, Computer: d.Hostname, Serial: d.SerialNumber, Platform: d.Platform, OS: strings.TrimSpace(d.OS.Name + " " + d.OS.Version),
		Sources: map[core.SourceKind]EncryptionSourceView{}, LastSeen: d.LastCheckIn}
	r.User = d.User.Email
	if r.User == "" {
		r.User = d.User.Name
	}
	r.Method = "BitLocker"
	if d.Platform == "macos" {
		r.Method = "FileVault"
	}
	var states []string
	for _, k := range []core.SourceKind{core.SourceJamf, core.SourceIntune, core.SourceAgent, core.SourceMDM} {
		p, ok := d.Sources[k]
		if !ok {
			continue
		}
		st := stateOf(p)
		if st == "" {
			continue
		}
		r.Sources[k] = EncryptionSourceView{State: st, LastCheckIn: p.LastCheckIn}
		states = append(states, st)
	}
	inProgress := false
	yes, no := false, false
	for _, s := range states {
		switch s {
		case "encrypting", "decrypting":
			inProgress = true
		case "encrypted":
			yes = true
		case "not_encrypted":
			no = true
		}
	}
	r.Disagree = yes && no
	switch {
	case inProgress:
		r.Status = EncInProgress
	case d.Encrypted != nil && *d.Encrypted:
		r.Status = EncEncrypted
	case d.Encrypted != nil:
		r.Status = EncNotEncrypted
	case yes && !no:
		r.Status = EncEncrypted
	case no && !yes:
		r.Status = EncNotEncrypted
	default:
		r.Status = EncUnknown
	}
	return r
}

func encryptionRows(devices []core.FleetDevice, q EncryptionQuery) ([]EncryptionRow, *EncryptionResult, error) {
	status := strings.ToLower(strings.TrimSpace(q.Status))
	switch status {
	case "", EncEncrypted, EncNotEncrypted, EncInProgress, EncUnknown, "disagree":
	default:
		return nil, nil, fmt.Errorf("%w: status must be encrypted, not_encrypted, in_progress, unknown or disagree", core.ErrInvalid)
	}
	if len(q.Search) > 200 {
		return nil, nil, fmt.Errorf("%w: search is too long", core.ErrInvalid)
	}
	platform := strings.ToLower(q.Platform)
	source := core.SourceKind(strings.ToLower(q.Source))
	needle := strings.ToLower(strings.TrimSpace(q.Search))
	res := &EncryptionResult{ByPlatform: map[string]*EncryptionCounts{}, BySource: map[core.SourceKind]*EncryptionCounts{}}
	var rows []EncryptionRow
	for i := range devices {
		d := &devices[i]
		if d.Platform != "windows" && d.Platform != "macos" {
			continue
		}
		r := encryptionRow(d)
		res.All.add(r)
		if res.ByPlatform[d.Platform] == nil {
			res.ByPlatform[d.Platform] = &EncryptionCounts{}
		}
		res.ByPlatform[d.Platform].add(r)
		for k, v := range r.Sources {
			if res.BySource[k] == nil {
				res.BySource[k] = &EncryptionCounts{}
			}
			res.BySource[k].add(EncryptionRow{Status: map[string]string{"encrypted": EncEncrypted, "not_encrypted": EncNotEncrypted, "encrypting": EncInProgress, "decrypting": EncInProgress}[v.State]})
		}
		if platform != "" && d.Platform != platform {
			continue
		}
		if source != "" {
			if _, ok := r.Sources[source]; !ok {
				continue
			}
		}
		if status == "disagree" {
			if !r.Disagree {
				continue
			}
		} else if status != "" && r.Status != status {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(r.Computer+" "+r.User+" "+r.Serial), needle) {
			continue
		}
		rows = append(rows, r)
	}
	res.All.finish()
	for _, c := range res.ByPlatform {
		c.finish()
	}
	for _, c := range res.BySource {
		c.finish()
	}
	order := map[string]int{EncNotEncrypted: 0, EncInProgress: 1, EncUnknown: 2, EncEncrypted: 3}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Disagree != rows[j].Disagree {
			return rows[i].Disagree
		}
		if order[rows[i].Status] != order[rows[j].Status] {
			return order[rows[i].Status] < order[rows[j].Status]
		}
		return strings.ToLower(rows[i].Computer) < strings.ToLower(rows[j].Computer)
	})
	res.Total = len(rows)
	return rows, res, nil
}

// Encryption builds the Encryption page.
func Encryption(devices []core.FleetDevice, q EncryptionQuery) (*EncryptionResult, error) {
	rows, res, err := encryptionRows(devices, q)
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	q.Limit = min(q.Limit, 1000)
	q.Offset = max(q.Offset, 0)
	res.Offset, res.Limit = q.Offset, q.Limit
	res.Rows = []EncryptionRow{}
	if q.Offset < len(rows) {
		res.Rows = rows[q.Offset:min(len(rows), q.Offset+q.Limit)]
	}
	return res, nil
}

// WriteEncryptionCSV writes every matching row.
func WriteEncryptionCSV(devices []core.FleetDevice, q EncryptionQuery, loc *time.Location, w io.Writer) error {
	rows, _, err := encryptionRows(devices, q)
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
	label := map[string]string{EncEncrypted: "Encrypted", EncNotEncrypted: "Not encrypted", EncInProgress: "In progress", EncUnknown: "Unknown",
		"encrypting": "Encrypting", "decrypting": "Decrypting"}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Computer", "Serial number", "Platform", "OS", "User", "Method", "Status", "Jamf says", "Intune says", "Sources disagree", "Last seen"}); err != nil {
		return err
	}
	for _, r := range rows {
		yn := "No"
		if r.Disagree {
			yn = "Yes"
		}
		row := []string{r.Computer, r.Serial, platformLabel(r.Platform), r.OS, r.User, r.Method, label[r.Status],
			label[r.Sources[core.SourceJamf].State], label[r.Sources[core.SourceIntune].State], yn, ts(r.LastSeen)}
		for i := range row {
			row[i] = NeutralizeCSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
