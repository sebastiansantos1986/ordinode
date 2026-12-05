package vulnscan

import (
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// NormName lower-cases an app name, trims it and drops ".app".
func NormName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	return strings.TrimSuffix(n, ".app")
}

// nameHas: name is prefix, or prefix followed by " " or "(".
func nameHas(name, prefix string) bool {
	return name == prefix || strings.HasPrefix(name, prefix+" ") || strings.HasPrefix(name, prefix+"(")
}

func (p *Product) matchesName(n string) bool {
	for _, x := range p.Exclude {
		if nameHas(n, x) {
			return false
		}
	}
	for _, want := range p.Names {
		if nameHas(n, want) {
			return true
		}
	}
	return false
}

func (p *Product) publisherOK(publisher string) bool {
	pub := strings.ToLower(strings.TrimSpace(publisher))
	if pub == "" || len(p.Publishers) == 0 {
		return true
	}
	for _, want := range p.Publishers {
		if strings.Contains(pub, want) {
			return true
		}
	}
	return false
}

// MatchName returns the product whose name rules match an app display
// name, ignoring bundle IDs, keys and publishers (vendor product names
// such as CrowdStrike's; nil when none).
func MatchName(name string) *Product {
	n := NormName(name)
	if n == "" {
		return nil
	}
	for i := range Products {
		if Products[i].matchesName(n) {
			return &Products[i]
		}
	}
	return nil
}

// Identify returns the product of an installed app and the version to
// compare with NVD ranges ("" when the app reports no usable version), or
// nil when the app is not a curated product. See Product for the rules.
func Identify(app core.SourceApp) (*Product, string) {
	p := identify(app)
	if p == nil {
		return nil, ""
	}
	if p.Version != nil {
		return p, p.Version(app)
	}
	return p, CleanVersion(app.Version)
}

func identify(app core.SourceApp) *Product {
	if id := strings.ToLower(strings.TrimSpace(app.BundleID)); id != "" {
		for i := range Products {
			p := &Products[i]
			for _, b := range p.BundleIDs {
				if id == b {
					return p
				}
			}
			for _, k := range p.Keys {
				// MSI product-code prefixes ("{23170f69-40c1-27") match
				// the start of the code; key names match exactly
				// ("microsoft edge" is not "microsoft edgewebview").
				if id == k || strings.HasPrefix(k, "{") && strings.HasPrefix(id, k) {
					return p
				}
			}
		}
	}
	n := NormName(app.Name)
	if n == "" {
		return nil
	}
	for i := range Products {
		p := &Products[i]
		if p.matchesName(n) && p.publisherOK(app.Publisher) {
			return p
		}
	}
	return nil
}
