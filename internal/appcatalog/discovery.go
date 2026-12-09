package appcatalog

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Latest is what discovery found for an entry.
type Latest struct {
	EntryID     string    `json:"entry_id"`
	Version     string    `json:"version"`
	DownloadURL string    `json:"download_url"`
	SHA256      string    `json:"sha256,omitempty"` // lower-case hex, when the vendor publishes it
	CheckedAt   time.Time `json:"checked_at"`
}

// Discoverer finds the latest version of catalog entries. Every request
// (and every redirect) goes to an https URL on a host of the catalog's
// allowed_hosts; responses are capped at MaxResponseBytes. Results are
// cached for CacheTTL.
type Discoverer struct {
	Catalog *Catalog
	// Client is the HTTP client (nil = a client with a 30 s timeout that
	// refuses private addresses, see safeDial). Its CheckRedirect is
	// replaced: redirects are followed only to allowed hosts over https, at
	// most 5. A caller-provided Client keeps its own Transport (tests).
	Client   *http.Client
	CacheTTL time.Duration // 0 = 1 hour
	Now      func() time.Time
	// UserAgent sent to vendors (default "Ordinode-AppCatalog/1").
	UserAgent string

	mu        sync.Mutex
	defClient *http.Client
	cache     map[string]Latest
	failed    map[string]failure // recent failures: not retried for FailureTTL
}

type failure struct {
	err error
	at  time.Time
}

// FailureTTL: a failed discovery is answered from memory for this long, so
// viewers reloading ?latest=1 cannot make the server hammer a vendor that is
// down (Shield).
const FailureTTL = 5 * time.Minute

// MaxResponseBytes caps a discovery response.
const MaxResponseBytes = 8 << 20

// ErrDiscovery wraps discovery failures (vendor down, format changed).
var ErrDiscovery = errors.New("appcatalog: version discovery failed")

func (d *Discoverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now().UTC()
}

func (d *Discoverer) client() *http.Client {
	base := d.Client
	if base == nil {
		d.mu.Lock()
		if d.defClient == nil {
			d.defClient = &http.Client{Timeout: 30 * time.Second, Transport: safeTransport()}
		}
		base = d.defClient
		d.mu.Unlock()
	}
	c := *base
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return d.checkRequestURL(req.URL)
	}
	return &c
}

func (d *Discoverer) checkRequestURL(u *url.URL) error {
	if u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return fmt.Errorf("refusing %s: only https on the default port", u.Redacted())
	}
	if !d.Catalog.HostAllowed(u.Hostname()) {
		return fmt.Errorf("refusing %s: host not allow-listed", u.Hostname())
	}
	return nil
}

func (d *Discoverer) get(ctx context.Context, rawURL string, accept string) (body []byte, final *url.URL, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	if err := d.checkRequestURL(u); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	ua := d.UserAgent
	if ua == "" {
		ua = "Ordinode-AppCatalog/1"
	}
	req.Header.Set("User-Agent", ua)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := d.client().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s: HTTP %d", u.Host+u.Path, resp.StatusCode)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > MaxResponseBytes {
		return nil, nil, fmt.Errorf("GET %s: response larger than %d bytes", u.Host+u.Path, MaxResponseBytes)
	}
	return body, resp.Request.URL, nil
}

// LatestVersion returns the vendor's latest version of an entry (cached).
func (d *Discoverer) LatestVersion(ctx context.Context, entryID string) (*Latest, error) {
	e, ok := d.Catalog.Get(entryID)
	if !ok {
		return nil, fmt.Errorf("appcatalog: no app %q: %w", entryID, core.ErrNotFound)
	}
	ttl := d.CacheTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	d.mu.Lock()
	if l, ok := d.cache[e.ID]; ok && d.now().Sub(l.CheckedAt) < ttl {
		d.mu.Unlock()
		return &l, nil
	}
	if f, ok := d.failed[e.ID]; ok && d.now().Sub(f.at) < FailureTTL {
		d.mu.Unlock()
		return nil, f.err
	}
	d.mu.Unlock()
	l, err := d.discover(ctx, e)
	if err != nil {
		err = fmt.Errorf("%w: %s: %v", ErrDiscovery, e.ID, err)
		if ctx.Err() == nil { // a canceled request says nothing about the vendor
			d.mu.Lock()
			if d.failed == nil {
				d.failed = map[string]failure{}
			}
			d.failed[e.ID] = failure{err, d.now()}
			d.mu.Unlock()
		}
		return nil, err
	}
	d.mu.Lock()
	if d.cache == nil {
		d.cache = map[string]Latest{}
	}
	d.cache[e.ID] = *l
	delete(d.failed, e.ID)
	d.mu.Unlock()
	return l, nil
}

// Forget drops cached results (all when id is "").
func (d *Discoverer) Forget(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id == "" {
		d.cache, d.failed = nil, nil
		return
	}
	delete(d.cache, id)
	delete(d.failed, id)
}

func firstGroup(re string, s string) (string, error) {
	m := regexp.MustCompile(re).FindStringSubmatch(s) // validated by Load
	if m == nil || m[1] == "" {
		return "", fmt.Errorf("version pattern %q did not match", re)
	}
	return m[1], nil
}

func (d *Discoverer) discover(ctx context.Context, e *Entry) (*Latest, error) {
	ds := e.Discovery
	var version, dl, sum string
	switch ds.Type {
	case DiscoverJSON:
		body, _, err := d.get(ctx, ds.URL, "application/json")
		if err != nil {
			return nil, err
		}
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("not JSON: %v", err)
		}
		if version, err = lookupString(doc, ds.VersionPath); err != nil {
			return nil, err
		}
		if ds.Regex != "" {
			if version, err = firstGroup(ds.Regex, version); err != nil {
				return nil, err
			}
		}
		if ds.URLPath != "" {
			if dl, err = lookupString(doc, ds.URLPath); err != nil {
				return nil, err
			}
		}
		if ds.SHA256Path != "" {
			if sum, err = lookupString(doc, ds.SHA256Path); err != nil {
				return nil, err
			}
		}
	case DiscoverText:
		body, _, err := d.get(ctx, ds.URL, "")
		if err != nil {
			return nil, err
		}
		if version, err = firstGroup(ds.Regex, string(body)); err != nil {
			return nil, err
		}
	case DiscoverRedirect:
		_, final, err := d.get(ctx, ds.URL, "")
		if err != nil {
			return nil, err
		}
		if version, err = firstGroup(ds.Regex, final.String()); err != nil {
			return nil, err
		}
		if e.Download.UseFinalURL {
			dl = final.String()
		}
	case DiscoverGitHub:
		body, _, err := d.get(ctx, "https://api.github.com/repos/"+ds.Repo+"/releases/latest", "application/vnd.github+json")
		if err != nil {
			return nil, err
		}
		var rel struct {
			Tag        string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
			Assets     []struct {
				Name   string `json:"name"`
				URL    string `json:"browser_download_url"`
				Digest string `json:"digest"` // "sha256:<hex>" (GitHub, 2025+)
			} `json:"assets"`
		}
		if err := json.Unmarshal(body, &rel); err != nil {
			return nil, fmt.Errorf("not a GitHub release: %v", err)
		}
		if rel.Draft || rel.Prerelease {
			return nil, errors.New("latest release is a draft or prerelease")
		}
		version = rel.Tag
		if ds.Regex != "" {
			if version, err = firstGroup(ds.Regex, rel.Tag); err != nil {
				return nil, err
			}
		}
		if !VersionRE.MatchString(version) {
			return nil, fmt.Errorf("version %q is not a version", version)
		}
		are := regexp.MustCompile("^" + strings.ReplaceAll(ds.AssetRegex, "{version}", regexp.QuoteMeta(version)) + "$")
		for _, a := range rel.Assets {
			if are.MatchString(a.Name) {
				dl = a.URL
				if h, ok := strings.CutPrefix(a.Digest, "sha256:"); ok {
					sum = h
				}
				break
			}
		}
		if dl == "" {
			return nil, fmt.Errorf("release %s has no asset matching %q", rel.Tag, ds.AssetRegex)
		}
	}
	if ds.PlusToDot {
		version = strings.ReplaceAll(version, "+", ".")
	}
	version = strings.TrimSpace(version)
	if !VersionRE.MatchString(version) {
		return nil, fmt.Errorf("version %q is not a version", version)
	}
	if dl == "" {
		var err error
		if dl, err = e.DownloadURL(version); err != nil {
			return nil, err
		}
	}
	u, err := url.Parse(dl)
	if err != nil {
		return nil, fmt.Errorf("download url: %v", err)
	}
	if err := d.checkRequestURL(u); err != nil {
		return nil, fmt.Errorf("download url: %v", err)
	}
	// The agents accept only URLs of the entry's pattern (version included
	// where the vendor puts it in the URL): refuse anything else here
	// already, so a changed vendor answer fails discovery, not every job.
	if !e.URLAllowed(u.String(), version) {
		return nil, fmt.Errorf("download url %s does not match the catalog's url_pattern", u.Redacted())
	}
	if sum != "" {
		if sum, err = normalizeSHA256(sum); err != nil {
			return nil, err
		}
	}
	if e.Download.RequireSHA256 && sum == "" {
		return nil, errors.New("the vendor did not publish a SHA-256 for the download (required for this app)")
	}
	return &Latest{EntryID: e.ID, Version: version, DownloadURL: u.String(), SHA256: sum, CheckedAt: d.now()}, nil
}

// normalizeSHA256 accepts hex or base64 and returns lower-case hex.
func normalizeSHA256(s string) (string, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return strings.ToLower(s), nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return hex.EncodeToString(b), nil
	}
	return "", fmt.Errorf("checksum %q is not a SHA-256", s)
}

// --- JSON paths ---------------------------------------------------------------------------------------------------

type pathSeg struct {
	name   string
	index  int // >= 0: array index
	filter [][2]string
}

func parsePath(p string) ([]pathSeg, error) {
	var segs []pathSeg
	for len(p) > 0 {
		var part string
		if strings.HasPrefix(p, "[") {
			end := strings.Index(p, "]")
			if end < 0 {
				return nil, errors.New("unclosed [")
			}
			part, p = p[:end+1], p[end+1:]
			p = strings.TrimPrefix(p, ".")
			var f [][2]string
			for _, kv := range strings.Split(part[1:len(part)-1], ",") {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" {
					return nil, fmt.Errorf("bad filter %q", part)
				}
				f = append(f, [2]string{k, v})
			}
			segs = append(segs, pathSeg{index: -1, filter: f})
			continue
		}
		part, p, _ = strings.Cut(p, ".")
		if part == "" {
			return nil, errors.New("empty segment")
		}
		if n, err := strconv.Atoi(part); err == nil && n >= 0 {
			segs = append(segs, pathSeg{index: n})
			continue
		}
		segs = append(segs, pathSeg{name: part, index: -1})
	}
	if len(segs) == 0 {
		return nil, errors.New("empty path")
	}
	return segs, nil
}

func lookupString(doc any, p string) (string, error) {
	segs, err := parsePath(p)
	if err != nil {
		return "", err
	}
	cur := doc
	for _, s := range segs {
		switch {
		case s.filter != nil:
			arr, ok := cur.([]any)
			if !ok {
				return "", fmt.Errorf("%s: not an array", p)
			}
			var found any
			for _, el := range arr {
				m, ok := el.(map[string]any)
				if !ok {
					continue
				}
				all := true
				for _, kv := range s.filter {
					if v, ok := m[kv[0]].(string); !ok || !strings.EqualFold(v, kv[1]) {
						all = false
						break
					}
				}
				if all {
					found = el
					break
				}
			}
			if found == nil {
				return "", fmt.Errorf("%s: no element matches the filter", p)
			}
			cur = found
		case s.index >= 0:
			arr, ok := cur.([]any)
			if !ok || s.index >= len(arr) {
				return "", fmt.Errorf("%s: no element %d", p, s.index)
			}
			cur = arr[s.index]
		default:
			m, ok := cur.(map[string]any)
			if !ok {
				return "", fmt.Errorf("%s: %s is not in an object", p, s.name)
			}
			if cur, ok = m[s.name]; !ok {
				return "", fmt.Errorf("%s: no %s", p, s.name)
			}
		}
	}
	switch v := cur.(type) {
	case string:
		return v, nil
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	}
	return "", fmt.Errorf("%s: not a string", p)
}

// --- private addresses ------------------------------------------------------------------------------------------

// blockedIP reports addresses discovery must never connect to, whatever
// DNS says for an allow-listed host (Shield): loopback, private (RFC 1918,
// fc00::/7), link-local (169.254/16 cloud metadata, fe80::/10),
// unspecified, multicast, CGNAT 100.64/10 and IPv4-mapped forms of those.
func blockedIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10
			return true
		}
		if v4[0] == 0 || v4[0] >= 240 { // "this network", reserved 240/4 and broadcast
			return true
		}
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 { // 192.0.0.0/24 (IETF protocol assignments)
			return true
		}
		if v4[0] == 198 && v4[1]&0xfe == 18 { // 198.18.0.0/15 (benchmarking, used inside networks)
			return true
		}
	} else if len(ip) == net.IPv6len {
		// IPv6 forms that carry an IPv4 address a gateway may translate to:
		// NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4 2002::/16.
		switch {
		case ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b && ip[4] == 0 && ip[5] == 1:
			return true // 64:ff9b:1::/48, local-use NAT64: any embedding
		case ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b:
			if blockedIP(net.IP(ip[12:16])) {
				return true
			}
		case ip[0] == 0x20 && ip[1] == 0x02:
			if blockedIP(net.IP(ip[2:6])) {
				return true
			}
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// safeDial resolves the host itself, refuses the connection when any
// resolved address is blocked, and connects to the checked address (so a
// second, different DNS answer cannot slip in: no rebinding). Connections
// to the HTTPS proxy from the environment are not checked (the proxy
// resolves the vendor; a company proxy usually has a private address).
func safeDial(proxyAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if proxyAddr != "" && strings.EqualFold(addr, proxyAddr) {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("refusing %s: no address", host)
		}
		for _, ip := range ips {
			if blockedIP(ip) {
				return nil, fmt.Errorf("refusing %s: it resolves to a private or local address (%s)", host, ip)
			}
		}
		var last error
		for _, ip := range ips {
			c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}

// safeTransport is the default discovery transport: the environment's
// proxy, TLS 1.2+, and safeDial.
func safeTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	proxyAddr := ""
	if p, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}); err == nil && p != nil {
		port := p.Port()
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[p.Scheme]
		}
		proxyAddr = net.JoinHostPort(p.Hostname(), port)
	}
	t.DialContext = safeDial(proxyAddr)
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	t.TLSClientConfig.MinVersion = tls.VersionTLS12
	return t
}
