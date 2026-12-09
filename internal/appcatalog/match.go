package appcatalog

import (
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type matcher struct {
	name, publisher *regexp.Regexp
}

var (
	matchMu    sync.Mutex
	matchCache = map[string]*matcher{} // key: pattern pair
)

func compiled(e *Entry) *matcher {
	key := e.Detection.DisplayName + "\x00" + e.Detection.Publisher
	matchMu.Lock()
	defer matchMu.Unlock()
	if m, ok := matchCache[key]; ok {
		return m
	}
	m := &matcher{}
	if e.Detection.DisplayName != "" {
		m.name = regexp.MustCompile("(?i)" + e.Detection.DisplayName) // validated by Load
	}
	if e.Detection.Publisher != "" {
		m.publisher = regexp.MustCompile("(?i)" + e.Detection.Publisher)
	}
	matchCache[key] = m
	return m
}

// normPlatform accepts "windows", "Windows", "macos", "macOS", "mac", "darwin".
func normPlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "windows", "win":
		return PlatformWindows
	case "macos", "mac", "darwin", "osx":
		return PlatformMacOS
	}
	return ""
}

// Match returns the catalog entry for an installed app, by the name and
// publisher the inventory reports, on a platform ("windows" | "macos").
// On macOS the name is compared with the app's bundle name ("Google
// Chrome" for "/Applications/Google Chrome.app") and the entry's Name;
// use MatchApp when the bundle ID is known. nil = not in the catalog
// (not patchable).
func (c *Catalog) Match(appName, publisher, platform string) *Entry {
	return c.MatchApp(core.SourceApp{Name: appName, Publisher: publisher}, platform)
}

// MatchApp is Match with the whole inventory record: on macOS the bundle
// ID decides when the inventory has one.
func (c *Catalog) MatchApp(a core.SourceApp, platform string) *Entry {
	if c == nil {
		return nil
	}
	p := normPlatform(platform)
	name := strings.TrimSpace(a.Name)
	pub := strings.TrimSpace(a.Publisher)
	for i := range c.Apps {
		e := &c.Apps[i]
		if e.Platform != p {
			continue
		}
		switch p {
		case PlatformWindows:
			m := compiled(e)
			if m.name == nil || !m.name.MatchString(name) {
				continue
			}
			// The publisher must agree when the inventory reports one, so a
			// look-alike "Google Chrome" from another publisher is not ours.
			if m.publisher != nil && pub != "" && !m.publisher.MatchString(pub) {
				continue
			}
		case PlatformMacOS:
			if bid := strings.TrimSpace(a.BundleID); bid != "" && strings.Contains(bid, ".") {
				if !strings.EqualFold(bid, e.Detection.BundleID) {
					continue
				}
			} else {
				base := strings.TrimSuffix(path.Base(e.Detection.AppPath), ".app")
				n := strings.TrimSuffix(name, ".app")
				if !strings.EqualFold(n, base) && !strings.EqualFold(n, e.Name) {
					continue
				}
			}
		default:
			return nil
		}
		cp := *e
		return &cp
	}
	return nil
}

// Patchable reports whether the installed app is in the catalog (the
// "patchable" flag of GET /api/v1/posture/apps) and its catalog_id.
func (c *Catalog) Patchable(appName, publisher, platform string) (bool, string) {
	if e := c.Match(appName, publisher, platform); e != nil {
		return true, e.ID
	}
	return false, ""
}

// Match uses the embedded catalog (nil when it does not load).
func Match(appName, publisher, platform string) *Entry {
	c, err := Default()
	if err != nil {
		return nil
	}
	return c.Match(appName, publisher, platform)
}
