// Package spider crawls a site by following the links in its HTML, so Kanca
// knows about pages the operator didn't click through: they are recorded like
// captured traffic and so fill the site map and what a site scan probes.
//
// It only ever sends GET requests. It follows links, frames, GET forms (with
// their default values) and the URLs in /sitemap.xml, never submits POST
// forms, avoids links that look like they log out, and never leaves the hosts
// Include accepts. It doesn't run JavaScript, so pages that build their links
// in the browser stay unseen. Use it only on sites you're allowed to test.
package spider

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// Highlight and Comment mark the spider's flows in Proxy History.
const (
	Highlight = "spider"
	Comment   = "Found by the spider"
)

// Config describes one crawl.
type Config struct {
	// Seeds are absolute URLs to start from, typically pages already
	// captured on the target.
	Seeds []string
	// Include reports whether an authority (host:port, as flows record it)
	// may be crawled. Links to anywhere else are not followed.
	Include func(authority string) bool
	// Headers returns the headers to send to an authority, e.g. the cookies of
	// a request captured there, so pages behind a login are reached. Nil, or a
	// nil result, sends no extra headers.
	Headers func(authority string) http.Header
	// MaxPages caps the requests sent (default 200), MaxDepth how many links
	// away from a seed the crawl goes (default 5).
	MaxPages int
	MaxDepth int
	// Delay waits between requests (default none).
	Delay            time.Duration
	InsecureUpstream bool
	// BeforeSend, if set, is called before every request; returning false
	// stops the crawl. It lets callers count requests against a budget.
	BeforeSend func() bool
	// OnFlow receives every exchange, already marked with Highlight and
	// Comment, typically to record it.
	OnFlow func(*proxy.Flow)
	// OnProgress is called after every request.
	OnProgress func(Progress)
}

// Progress reports a crawl in flight.
type Progress struct {
	Fetched int    `json:"fetched"`
	Queued  int    `json:"queued"`
	Current string `json:"current"`
}

// Result summarises a finished crawl.
type Result struct {
	// Fetched counts requests sent; Errors those that failed to connect.
	Fetched int `json:"fetched"`
	Errors  int `json:"errors"`
	// Pages counts distinct URLs the crawl reached, seeds included.
	Pages int `json:"pages"`
	// Stopped is true when ctx was cancelled or BeforeSend said no; Capped
	// when MaxPages ran out with pages still queued.
	Stopped bool `json:"stopped"`
	Capped  bool `json:"capped"`
}

// maxPerShape is how many URLs that differ only in their parameter values (a
// calendar, a paginated list, a session id in the path's query) are fetched,
// so a crawl doesn't spend its budget walking one endless series.
const maxPerShape = 3

// logoutRe matches links that would end the session the crawl relies on.
var logoutRe = regexp.MustCompile(`(?i)(log|sign)[-_ ]?(out|off)`)

// staticExt are files with no links to follow and nothing to scan.
var staticExt = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".pdf": true, ".zip": true, ".gz": true,
}

type item struct {
	url   *url.URL
	depth int
}

// Run crawls until the queue empties, a cap is reached or ctx ends.
func Run(ctx context.Context, cfg Config) Result {
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 200
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 5
	}
	c := &crawler{
		cfg:    cfg,
		sender: proxy.NewSender(proxy.SenderConfig{InsecureUpstream: cfg.InsecureUpstream}),
		seen:   map[string]bool{},
		shapes: map[string]int{},
	}
	origins := map[string]bool{}
	for _, s := range cfg.Seeds {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		normalize(u)
		if !c.allowed(u) {
			continue
		}
		c.enqueue(u, 0)
		origins[u.Scheme+"://"+u.Host] = true
	}
	// Sitemaps list pages that nothing links to.
	sorted := make([]string, 0, len(origins))
	for o := range origins {
		sorted = append(sorted, o)
	}
	sort.Strings(sorted)
	for _, o := range sorted {
		if u, err := url.Parse(o + "/sitemap.xml"); err == nil {
			c.enqueue(u, 1)
		}
	}

	for len(c.queue) > 0 {
		if ctx.Err() != nil {
			c.res.Stopped = true
			break
		}
		if c.res.Fetched >= cfg.MaxPages {
			c.res.Capped = true
			break
		}
		it := c.queue[0]
		c.queue = c.queue[1:]
		if c.res.Fetched > 0 && cfg.Delay > 0 {
			select {
			case <-ctx.Done():
				c.res.Stopped = true
				return c.res
			case <-time.After(cfg.Delay):
			}
		}
		if cfg.BeforeSend != nil && !cfg.BeforeSend() {
			c.res.Stopped = true
			break
		}
		c.fetch(ctx, it)
		if cfg.OnProgress != nil {
			cfg.OnProgress(Progress{Fetched: c.res.Fetched, Queued: len(c.queue), Current: it.url.String()})
		}
	}
	return c.res
}

type crawler struct {
	cfg    Config
	sender *proxy.Sender
	queue  []item
	seen   map[string]bool
	shapes map[string]int
	res    Result
}

func (c *crawler) allowed(u *url.URL) bool {
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return c.cfg.Include != nil && c.cfg.Include(u.Host)
}

// normalize puts u in the form captured flows use, so the spider's flows land
// on the same site map host: HTTPS with an explicit port (as a CONNECT names
// it), HTTP without ":80" (as a browser's Host header does). The host is
// lower-cased and the fragment dropped.
func normalize(u *url.URL) {
	u.Fragment, u.RawFragment = "", ""
	host, port := strings.ToLower(u.Hostname()), u.Port()
	switch {
	case u.Scheme == "https" && port == "":
		port = "443"
	case u.Scheme == "http" && port == "80":
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
}

// headerHost is the Host header for u: what a browser sends, without the
// scheme's default port.
func headerHost(u *url.URL) string {
	if (u.Scheme != "https" || u.Port() != "443") && (u.Scheme != "http" || u.Port() != "80") {
		return u.Host
	}
	if h := u.Hostname(); strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return u.Hostname()
}

// enqueue adds u unless it was seen, is out of scope, is a static file, looks
// like a logout, or its shape has had its share.
func (c *crawler) enqueue(u *url.URL, depth int) {
	normalize(u)
	if depth > c.cfg.MaxDepth || !c.allowed(u) {
		return
	}
	key := u.String()
	if c.seen[key] {
		return
	}
	if staticExt[strings.ToLower(path.Ext(u.Path))] || logoutRe.MatchString(u.Path+"?"+u.RawQuery) {
		return
	}
	shape := shapeKey(u)
	if c.shapes[shape] >= maxPerShape {
		return
	}
	c.seen[key] = true
	c.shapes[shape]++
	c.res.Pages++
	c.queue = append(c.queue, item{url: u, depth: depth})
}

// shapeKey is the URL without its parameter values.
func shapeKey(u *url.URL) string {
	names := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.ToLower(u.Scheme+"://"+u.Host) + u.Path + "?" + strings.Join(names, "&")
}

// hopHeaders aren't copied from the captured request: they describe that
// connection or body, or would make the server answer 304 with no page.
var hopHeaders = []string{
	"Content-Length", "Content-Type", "Transfer-Encoding", "Connection",
	"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range", "Range",
}

func (c *crawler) fetch(ctx context.Context, it item) {
	req := &http.Request{Method: http.MethodGet, URL: it.url, Host: headerHost(it.url), Header: http.Header{}}
	if c.cfg.Headers != nil {
		for k, v := range c.cfg.Headers(it.url.Host) {
			req.Header[k] = append([]string(nil), v...)
		}
	}
	for _, h := range hopHeaders {
		req.Header.Del(h)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
	}
	f := c.sender.Send(ctx, proxy.SerializeRequest(req, nil), it.url.Scheme, it.url.Host)
	c.res.Fetched++
	f.Highlight, f.Comment = Highlight, Comment
	if c.cfg.OnFlow != nil {
		c.cfg.OnFlow(f)
	}
	if f.Error != "" {
		c.res.Errors++
		return
	}

	if f.StatusCode >= 300 && f.StatusCode < 400 {
		if loc := f.Response.Headers.Get("Location"); loc != "" {
			if next, err := it.url.Parse(loc); err == nil {
				c.enqueue(next, it.depth+1)
			}
		}
		return
	}
	if f.StatusCode != http.StatusOK {
		return
	}
	body := f.Response.DecodedBodyString()
	if path.Base(it.url.Path) == "sitemap.xml" {
		for _, s := range sitemapURLs(body) {
			if u, err := url.Parse(s); err == nil {
				c.enqueue(u, it.depth)
			}
		}
		return
	}
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	if !strings.Contains(ct, "html") {
		return
	}
	for _, s := range extract(it.url, body) {
		if u, err := url.Parse(s); err == nil {
			c.enqueue(u, it.depth+1)
		}
	}
}
