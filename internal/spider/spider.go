// Package spider crawls a site by following the links in its HTML, so Kanca
// knows about pages the operator didn't click through: they are recorded like
// captured traffic and so fill the site map and what a site scan probes.
//
// It only ever sends GET requests. It follows links, frames, GET forms (with
// their default values) and the URLs in /sitemap.xml, never submits POST
// forms, leaves out links that look like they log out or change something
// (/posts/1/delete), and never leaves the hosts Include accepts. Pages that were
// captured already aren't fetched again: it reads their links from what was
// recorded, so that crawling a site again goes on from there. It doesn't run
// JavaScript, so pages that build their links in the browser stay unseen. Use
// it only on sites you're allowed to test.
package spider

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gorkemguler/kanca/internal/action"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/shape"
)

// Highlight and Comment mark the spider's flows in Proxy History.
const (
	Highlight = proxy.BySpider
	Comment   = "Found by the spider"
)

// Config describes one crawl.
type Config struct {
	// Seeds are absolute URLs to fetch first, typically the root of each site.
	Seeds []string
	// Captured are exchanges recorded on the target, each URL's latest first.
	// Unless they are seeds, they aren't fetched again, but their links are
	// followed, in this order.
	Captured []*proxy.Flow
	// Include reports whether an authority (host:port, as flows record it)
	// may be crawled. Links to anywhere else are not followed.
	Include func(authority string) bool
	// Headers returns the headers to send to an authority, e.g. the cookies of
	// a request captured there, so pages behind a login are reached. Nil, or a
	// nil result, sends no extra headers.
	Headers func(authority string) http.Header
	// MaxPages caps the requests sent (default 200), MaxDepth how many links
	// away from a seed or captured page the crawl goes (default 5).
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
	// Pages counts the URLs it found that weren't captured before, and Left
	// those of them it didn't get to.
	Pages int `json:"pages"`
	Left  int `json:"left"`
	// Skipped are the links left out because following them looks like it would
	// log out or change something.
	Skipped []string `json:"skipped"`
	// Stopped is true when ctx was cancelled or BeforeSend said no; Capped
	// when MaxPages ran out with something left to fetch.
	Stopped bool `json:"stopped"`
	Capped  bool `json:"capped"`
}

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
	// guess marks an address that is tried although no page mentions it.
	guess bool
}

// captured is a page whose links are read from what was recorded.
type captured struct {
	url  *url.URL
	flow *proxy.Flow
}

// Run crawls until there is nothing left to follow, a cap is reached or ctx
// ends.
func Run(ctx context.Context, cfg Config) Result {
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 200
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 5
	}
	c := &crawler{
		cfg:      cfg,
		sender:   proxy.NewSender(proxy.SenderConfig{InsecureUpstream: cfg.InsecureUpstream, KeepAlive: true}),
		queues:   make([][]item, cfg.MaxDepth+1),
		seen:     map[string]bool{},
		captured: map[string]bool{},
		shapes:   map[string]int{},
	}
	defer c.sender.Close()
	c.run(ctx)
	for _, q := range c.queues {
		for _, it := range q {
			if !it.guess && !c.captured[it.url.String()] {
				c.res.Left++
			}
		}
	}
	return c.res
}

type crawler struct {
	cfg    Config
	sender *proxy.Sender
	// queues holds what is still to be fetched by its depth: the fewer links
	// away, the earlier.
	queues [][]item
	// unread are the captured pages whose links weren't looked at yet.
	unread   []captured
	seen     map[string]bool // URLs queued or left out
	captured map[string]bool
	shapes   map[string]int
	res      Result
}

func (c *crawler) run(ctx context.Context) {
	for _, f := range c.cfg.Captured {
		u, err := url.Parse(f.URL)
		if err != nil {
			continue
		}
		normalize(u)
		if key := u.String(); c.allowed(u) && !c.captured[key] {
			c.captured[key] = true
			c.shapes[shapeKey(u)]++
			c.unread = append(c.unread, captured{u, f})
		}
	}
	var origins []string
	for _, s := range c.cfg.Seeds {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		normalize(u)
		if !c.allowed(u) {
			continue
		}
		c.enqueue(u, 0)
		if o := u.Scheme + "://" + u.Host; !slices.Contains(origins, o) {
			origins = append(origins, o)
		}
	}
	// Sitemaps list pages that nothing links to.
	for _, o := range origins {
		u, err := url.Parse(o + "/sitemap.xml")
		if key := o + "/sitemap.xml"; err == nil && !c.seen[key] && !c.captured[key] {
			c.seen[key] = true
			c.queues[1] = append(c.queues[1], item{url: u, depth: 1, guess: true})
		}
	}

	for {
		if ctx.Err() != nil {
			c.res.Stopped = true
			return
		}
		depth := slices.IndexFunc(c.queues, func(q []item) bool { return len(q) > 0 })
		if len(c.unread) > 0 && (depth < 0 || depth > 1) {
			// Unlike fetching a page, reading a captured one costs the target
			// nothing, so it is put off only for pages that are as close.
			p := c.unread[0]
			c.unread = c.unread[1:]
			if !c.seen[p.url.String()] {
				c.follow(p.url, p.flow, 0)
			}
			continue
		}
		if depth < 0 {
			return
		}
		if c.res.Fetched >= c.cfg.MaxPages {
			c.res.Capped = true
			return
		}
		if c.res.Fetched > 0 && c.cfg.Delay > 0 {
			select {
			case <-ctx.Done():
				c.res.Stopped = true
				return
			case <-time.After(c.cfg.Delay):
			}
		}
		if c.cfg.BeforeSend != nil && !c.cfg.BeforeSend() {
			c.res.Stopped = true
			return
		}
		it := c.queues[depth][0]
		c.queues[depth] = c.queues[depth][1:]
		c.fetch(ctx, it)
		if c.cfg.OnProgress != nil {
			queued := 0
			for _, q := range c.queues {
				queued += len(q)
			}
			c.cfg.OnProgress(Progress{Fetched: c.res.Fetched, Queued: queued, Current: it.url.String()})
		}
	}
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

// link queues a link found on a page, unless what it leads to was captured.
func (c *crawler) link(u *url.URL, depth int) {
	normalize(u)
	if !c.captured[u.String()] {
		c.enqueue(u, depth)
	}
}

// enqueue adds u unless it was seen, is out of scope, is a static file, looks
// like it does something, or enough others have its shape.
func (c *crawler) enqueue(u *url.URL, depth int) {
	if depth > c.cfg.MaxDepth || !c.allowed(u) {
		return
	}
	key := u.String()
	if c.seen[key] {
		return
	}
	if staticExt[strings.ToLower(path.Ext(u.Path))] {
		return
	}
	if action.EndsSession(u) || action.Changes(u) {
		c.seen[key] = true
		c.res.Skipped = append(c.res.Skipped, key)
		return
	}
	s := shapeKey(u)
	if c.shapes[s] >= shape.Max {
		return
	}
	c.seen[key] = true
	c.shapes[s]++
	if !c.captured[key] {
		c.res.Pages++
	}
	c.queues[depth] = append(c.queues[depth], item{url: u, depth: depth})
}

// shapeKey is the URL without the IDs in its path and its parameter values: of
// a calendar, a paginated list or a catalogue, a few pages are enough.
func shapeKey(u *url.URL) string {
	names := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.ToLower(u.Scheme+"://"+u.Host) + shape.Path(u.Path) + "?" + strings.Join(names, "&")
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

	c.follow(it.url, f, it.depth)
}

// follow queues what the answer from u leads to.
func (c *crawler) follow(u *url.URL, f *proxy.Flow, depth int) {
	add := func(ref string) {
		if next, err := u.Parse(ref); err == nil {
			c.link(next, depth+1)
		}
	}
	if loc := f.Response.Headers.Get("Location"); loc != "" && f.StatusCode >= 300 && f.StatusCode < 400 {
		add(loc)
	}
	if f.StatusCode != http.StatusOK {
		return
	}
	if strings.EqualFold(path.Ext(u.Path), ".xml") {
		// A sitemap, or an index of sitemaps.
		for _, s := range sitemapURLs(f.Response.DecodedBodyString()) {
			add(s)
		}
	} else if strings.Contains(strings.ToLower(f.Response.Headers.Get("Content-Type")), "html") {
		for _, s := range extract(u, f.Response.DecodedBodyString()) {
			add(s)
		}
	}
}
