package intel

import (
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

// catalog is the part of the curated product table (internal/vulnscan)
// that has NVD CPEs: the products whose CVEs are downloaded and matched.
var catalog = func() []*vulnscan.Product {
	var out []*vulnscan.Product
	for i := range vulnscan.Products {
		if p := &vulnscan.Products[i]; len(p.CPEs) > 0 {
			out = append(out, p)
		}
	}
	return out
}()

// normName lowercases an app name and drops ".app".
func normName(n string) string { return vulnscan.NormName(n) }

// aliases are other vendors' names for catalog products (CrowdStrike
// Spotlight product names without the version).
var aliases = map[string]string{
	"chrome": "chrome", "chrome enterprise": "chrome", "google chrome enterprise": "chrome",
	"edge": "edge", "microsoft edge chromium": "edge",
	"acrobat reader": "acrobat-reader", "acrobat reader dc": "acrobat-reader", "acrobat reader dc continuous": "acrobat-reader",
	"adobe acrobat reader dc continuous": "acrobat-reader", "acrobat dc": "acrobat", "acrobat dc continuous": "acrobat",
	"acrobat": "acrobat", "zoom client": "zoom", "zoom meetings": "zoom", "vs code": "vscode", "vlc": "vlc",
	"notepad++": "notepadpp", "7zip": "7zip", "teams": "teams", "microsoft teams": "teams", "thunderbird": "thunderbird",
	"onedrive": "onedrive", "webex": "webex", "webex meetings": "webex", "anyconnect": "secure-client", "anyconnect secure mobility client": "secure-client",
	"secure client": "secure-client", "python": "python", "node.js": "nodejs", "java": "java", "java runtime environment": "java", "jre": "java",
	"office": "office", "microsoft office": "office", "microsoft 365 apps": "office",
}

// ProductName returns the curated product name ("Google Chrome") for an
// app or vendor product name ("Chrome", "Google Chrome.app", "Acrobat
// Reader DC Continuous"), or "" when it is not a curated product.
func ProductName(name string) string {
	n := normName(name)
	if id, ok := aliases[n]; ok {
		if p := vulnscan.ByID(id); p != nil {
			return p.Name
		}
		return ""
	}
	if p := vulnscan.MatchName(n); p != nil {
		return p.Name
	}
	return ""
}

// WingetID returns the winget package ID for an app name ("" when the app
// is not in the catalog or has no reliable winget package).
func WingetID(name string) (id, product string) {
	n := normName(name)
	pid, ok := aliases[n]
	if !ok {
		if p := vulnscan.MatchName(n); p != nil {
			pid = p.ID
		}
	}
	if p := vulnscan.ByID(pid); p != nil {
		return p.Winget, p.Name
	}
	return "", ""
}
