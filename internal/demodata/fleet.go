package demodata

import (
	"fmt"
	"strings"
	"time"
)

// rng is splitmix64: tiny, fast and, unlike math/rand, guaranteed to give
// the same stream on every Go release (determinism is part of the
// generator's contract).
type rng struct{ s uint64 }

func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func newRNG(parts ...uint64) *rng {
	s := uint64(0x5ca1ab1e)
	for _, p := range parts {
		s = mix(s ^ p)
	}
	return &rng{s: s}
}

func (r *rng) next() uint64 {
	r.s += 0x9e3779b97f4a7c15
	return mix(r.s - 0x9e3779b97f4a7c15)
}

func (r *rng) float() float64 { return float64(r.next()>>11) / (1 << 53) }

func (r *rng) intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(r.next() % uint64(n))
}

func (r *rng) chance(p float64) bool { return r.float() < p }

func (r *rng) between(lo, hi float64) float64 { return lo + r.float()*(hi-lo) }

func (r *rng) weighted(weights []float64) int {
	total := 0.0
	for _, w := range weights {
		total += w
	}
	x := r.float() * total
	for i, w := range weights {
		if x < w {
			return i
		}
		x -= w
	}
	return len(weights) - 1
}

// hashHex returns n hex digits derived from the parts (stable IDs).
func hashHex(n int, parts ...uint64) string {
	r := newRNG(parts...)
	var b strings.Builder
	for b.Len() < n {
		fmt.Fprintf(&b, "%016x", r.next())
	}
	return b.String()[:n]
}

func guid(parts ...uint64) string {
	h := hashHex(32, parts...)
	// Version-4 / variant shape, so the IDs look like Graph IDs.
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-" + string("89ab"[h[16]%4]) + h[17:20] + "-" + h[20:32]
}

// serialChars excludes I and O (as hardware vendors do).
const serialChars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"

// fakeSerial: every serial starts with "ACM" so a demo serial can never be
// mistaken for a real device.
func fakeSerial(parts ...uint64) string {
	r := newRNG(parts...)
	b := []byte("ACM")
	for len(b) < 10 {
		b = append(b, serialChars[r.intn(len(serialChars))])
	}
	return string(b)
}

type person struct {
	first, last, dept string
	username, email   string
	macUser           bool
}

func (p person) name() string { return p.first + " " + p.last }

type install struct {
	app int // index into the platform's app list
	ver int // index into its versions
	day int // demo day the current version was installed (for timestamps)
}

// CrowdStrike record quirks.
const (
	csNormal       = iota
	csSerialFormat // serial in lower case with a dash (still matches after normalization)
	csNoSerial     // OEM placeholder serial: cannot be matched by serial
	csOldHostname  // device renamed; Falcon still reports the old name
)

type device struct {
	n        int // sequence number (stable ID)
	platform string
	model    int
	os       int
	person   int
	serial   string
	host     string

	inJamf, inIntune, inCS bool
	csQuirk                int
	oldHost                string
	duplicateCS            bool // an extra, stale Falcon record from before a reimage

	enrolledDay int     // demo day (may be negative)
	lastSeen    float64 // hours since start (all sources)
	stale       bool    // stopped checking in (lastSeen frozen)
	sensorStale bool    // the Falcon sensor stopped reporting while the MDM is fine
	csSeen      float64 // frozen Falcon last seen when sensorStale

	encrypted, firewall, sip, gatekeeper, managed bool
	sensor                                        int
	rfm                                           bool
	diligence                                     float64 // scales app update chances (laggards ~0.05)
	apps                                          []install
	retiredDay                                    int // -1 while in use
}

func (d *device) alive() bool { return d.retiredDay < 0 }

func (d *device) catalog() []appDef {
	if d.platform == "macos" {
		return macApps
	}
	return winApps
}

func (d *device) hw() hwModel {
	if d.platform == "macos" {
		return macModels[d.model]
	}
	return winModels[d.model]
}

func (d *device) release() osRelease {
	if d.platform == "macos" {
		return macReleases[d.os]
	}
	return winReleases[d.os]
}

// fleet is the whole state of one demo day.
type fleet struct {
	seed    uint64
	start   time.Time
	day     int
	people  []person
	devices []*device
	servers int
}

func (f *fleet) hoursNow() float64 { return float64(f.day) * 24 }

func (f *fleet) at(hours float64) time.Time {
	return f.start.Add(time.Duration(hours * float64(time.Hour))).UTC().Truncate(time.Second)
}

const (
	saltPeople = 1 + iota
	saltDevice
	saltSerial
	saltIntune
	saltAAD
	saltCSAID
	saltCSDup
	saltDay
	saltApp
	saltVuln
)

func newPeople(seed uint64, n int) []person {
	r := newRNG(seed, saltPeople)
	weights := make([]float64, len(departments))
	for i, d := range departments {
		weights[i] = d.weight
	}
	seen := map[string]int{}
	out := make([]person, 0, n)
	for len(out) < n {
		p := person{first: firstNames[r.intn(len(firstNames))], last: lastNames[r.intn(len(lastNames))]}
		dep := departments[r.weighted(weights)]
		p.dept = dep.name
		p.macUser = r.chance(dep.macPct)
		base := strings.ToLower(p.first + "." + p.last)
		seen[base]++
		if k := seen[base]; k > 1 {
			base = fmt.Sprintf("%s%d", base, k)
		}
		p.username = base
		p.email = base + "@acme.example"
		out = append(out, p)
	}
	return out
}

func modelWeights(ms []hwModel) []float64 {
	w := make([]float64, len(ms))
	for i, m := range ms {
		w[i] = m.weight
	}
	return w
}

func releaseWeights(rs []osRelease) []float64 {
	w := make([]float64, len(rs))
	for i, x := range rs {
		w[i] = x.weight
	}
	return w
}

func versionWeights(a appDef) []float64 {
	w := make([]float64, len(a.versions))
	for i, v := range a.versions {
		w[i] = v.weight
	}
	return w
}

// newDevice creates device n for p. golden: a new device gets the image's
// (older) app versions instead of the fleet's spread.
func (f *fleet) newDevice(r *rng, n, p int, platform string, golden bool) *device {
	d := &device{n: n, platform: platform, person: p, retiredDay: -1}
	if platform == "macos" {
		d.model = r.weighted(modelWeights(macModels))
		d.os = r.weighted(releaseWeights(macReleases))
		if macModels[d.model].arch == "x86_64" && d.os > 2 && r.chance(0.5) {
			d.os = 2 // older Intel Macs lag behind
		}
		d.sensor = r.weighted([]float64{1, 3, 12})
		d.sip = !r.chance(0.01)
		d.gatekeeper = !r.chance(0.03)
		d.firewall = r.chance(0.8)
		d.managed = !r.chance(0.02)
		d.encrypted = r.chance(0.93)
	} else {
		d.model = r.weighted(modelWeights(winModels))
		d.os = r.weighted(releaseWeights(winReleases))
		d.sensor = r.weighted([]float64{1, 3, 12})
		d.encrypted = r.chance(0.95)
		d.managed = true
	}
	if golden {
		d.os = len(f.releases(platform)) - 1
		if platform == "windows" {
			d.os = 3
		}
		d.sensor = 2
		d.encrypted = r.chance(0.6) // still encrypting during setup
	}
	d.diligence = r.between(0.6, 1)
	if r.chance(0.3) {
		d.diligence = r.between(0.02, 0.12) // rarely online long enough, no admin rights, ...
	}
	d.serial = fakeSerial(f.seed, saltSerial, uint64(n))
	d.host = fmt.Sprintf("%s-%04d", d.hw().host, n)
	d.rfm = r.chance(0.01)

	// Which sources know the device.
	x := r.float()
	if platform == "macos" {
		switch {
		case x < 0.80:
			d.inJamf, d.inCS = true, true
		case x < 0.90:
			d.inJamf = true // sensor missing
		case x < 0.95:
			d.inCS = true // not enrolled in Jamf
		default:
			d.inJamf, d.inCS = true, true
		}
		// Macs registered in Intune for Conditional Access.
		d.inIntune = d.inJamf && r.chance(0.3)
	} else {
		switch {
		case x < 0.84:
			d.inIntune, d.inCS = true, true
		case x < 0.92:
			d.inIntune = true
		default:
			d.inCS = true
		}
	}
	if golden {
		d.inCS = true
		if platform == "macos" {
			d.inJamf = true
		} else {
			d.inIntune = true
		}
	}

	// Apps.
	for i, a := range d.catalog() {
		if !r.chance(a.install) {
			continue
		}
		v := r.weighted(versionWeights(a))
		if golden {
			v = a.golden
		}
		d.apps = append(d.apps, install{app: i, ver: v, day: f.day - r.intn(120)})
	}
	return d
}

func (f *fleet) releases(platform string) []osRelease {
	if platform == "macos" {
		return macReleases
	}
	return winReleases
}

// newFleet builds day 0.
func newFleet(seed uint64, start time.Time, size int) *fleet {
	f := &fleet{seed: seed, start: start}
	f.people = newPeople(seed, size+size/5)
	r := newRNG(seed, saltDevice)
	for i := 0; i < size; i++ {
		p := i % len(f.people)
		platform := "windows"
		if f.people[p].macUser {
			platform = "macos"
		}
		d := f.newDevice(r, i+1, p, platform, false)
		d.enrolledDay = -30 - r.intn(900)
		d.lastSeen = f.hoursNow() - r.between(0.2, 20)
		switch y := r.float(); {
		case y < 0.04: // stopped checking in weeks ago
			d.stale = true
			d.lastSeen = f.hoursNow() - r.between(15*24, 80*24)
		case y < 0.07 && d.inCS && (d.inJamf || d.inIntune):
			d.sensorStale = true
			d.csSeen = f.hoursNow() - r.between(9*24, 40*24)
		}
		switch q := r.float(); {
		case !d.inCS:
		case q < 0.015:
			d.csQuirk = csSerialFormat
		case q < 0.025:
			d.csQuirk = csNoSerial
		case q < 0.035:
			d.csQuirk = csOldHostname
			d.oldHost = "DESKTOP-" + strings.ToUpper(hashHex(7, seed, saltCSAID, uint64(d.n), 7))
			if d.platform == "macos" {
				d.oldHost = d.people(f).first + "s-MacBook-Pro"
			}
		case q < 0.045:
			d.duplicateCS = true
		}
		f.devices = append(f.devices, d)
	}
	// A few servers: Falcon only; filtered out unless servers are included.
	f.servers = 4
	return f
}

func (d *device) people(f *fleet) person { return f.people[d.person] }

// advance moves the fleet one day forward (day f.day+1).
func (f *fleet) advance() {
	f.day++
	r := newRNG(f.seed, saltDay, uint64(f.day))
	now := f.hoursNow()
	for _, d := range f.devices {
		if !d.alive() {
			continue
		}
		// Check-ins.
		switch {
		case d.stale:
			if r.chance(0.08) {
				d.stale = false
				d.lastSeen = now - r.between(0.2, 20)
			}
		case r.chance(0.004):
			d.stale = true // lastSeen stays where it was
		default:
			d.lastSeen = now - r.between(0.2, 20)
		}
		if d.sensorStale && r.chance(0.1) {
			d.sensorStale = false
		} else if !d.sensorStale && d.inCS && !d.stale && r.chance(0.002) {
			d.sensorStale = true
			d.csSeen = d.lastSeen
		}
		if d.stale {
			continue
		}
		// App updates.
		cat := d.catalog()
		for i := range d.apps {
			in := &d.apps[i]
			a := cat[in.app]
			if in.ver < len(a.versions)-1 && r.chance(a.update*d.diligence) {
				in.ver++
				if r.chance(0.5) {
					in.ver = len(a.versions) - 1
				}
				in.day = f.day
			}
		}
		// Now and then an app is reinstalled from an old installer.
		if len(d.apps) > 0 && r.chance(0.004) {
			in := &d.apps[r.intn(len(d.apps))]
			if in.ver > 0 {
				in.ver = r.intn(in.ver)
				in.day = f.day
			}
		}
		// Occasionally someone installs another app (often an old build).
		if r.chance(0.01) {
			i := r.intn(len(cat))
			has := false
			for _, in := range d.apps {
				has = has || in.app == i
			}
			if !has {
				d.apps = append(d.apps, install{app: i, ver: r.intn(len(cat[i].versions)), day: f.day})
			}
		}
		// OS updates.
		rel := d.release()
		if rel.next >= 0 && r.chance(rel.upd) {
			d.os = rel.next
		}
		if !d.encrypted && r.chance(0.08) {
			d.encrypted = true
		}
		if d.sensor < 2 && r.chance(0.03) {
			d.sensor++
		}
	}
	// Retire and add devices.
	if r.chance(0.5) {
		var alive []*device
		for _, d := range f.devices {
			if d.alive() {
				alive = append(alive, d)
			}
		}
		if len(alive) > 0 {
			alive[r.intn(len(alive))].retiredDay = f.day
		}
	}
	if r.chance(0.6) {
		p := r.intn(len(f.people))
		platform := "windows"
		if f.people[p].macUser {
			platform = "macos"
		}
		d := f.newDevice(r, len(f.devices)+1, p, platform, true)
		d.enrolledDay = f.day
		d.lastSeen = now - r.between(0.2, 12)
		f.devices = append(f.devices, d)
	}
}

// build returns the fleet of day `day` (pure function of its inputs).
func build(seed uint64, start time.Time, size, day int) *fleet {
	f := newFleet(seed, start, size)
	for f.day < day {
		f.advance()
	}
	return f
}
