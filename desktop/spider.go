package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/spider"
)

// spiderMaxPages caps the requests one crawl sends.
const spiderMaxPages = 200

// SpiderProgress is emitted as "spider:progress" after each request.
type SpiderProgress struct {
	Run     int64  `json:"run"` // counts crawls and site scans
	Host    string `json:"host"`
	Fetched int    `json:"fetched"`
	Queued  int    `json:"queued"`
	Max     int    `json:"max"`
	Current string `json:"current"`
}

// SpiderDone is emitted as "spider:done" when a crawl ends.
type SpiderDone struct {
	Run     int64  `json:"run"`
	Host    string `json:"host"`
	Fetched int    `json:"fetched"`
	// Pages counts the pages it found that weren't captured before, Left those
	// of them it didn't get to.
	Pages   int  `json:"pages"`
	Left    int  `json:"left"`
	Errors  int  `json:"errors"`
	Stopped bool `json:"stopped"`
	// Capped is true when the request cap ran out with pages left to visit.
	Capped bool `json:"capped"`
	Max    int  `json:"max"`
	// Skipped are the links it didn't follow because they look like they log
	// out or change something.
	Skipped []string `json:"skipped"`
}

// StartSpider crawls host (host:port, as the site map shows it), which must be
// a target, or every target when host is "", in the background. It starts
// from each site's root and the links on the pages captured there, sends
// their cookies so pages behind a login are reached, and records what it
// fetches in Proxy History, marked as the spider's. As captured pages aren't
// fetched again, crawling again goes on where the last crawl ended. Progress
// arrives as spider:progress events, then spider:done.
func (a *App) StartSpider(host string) error {
	include, err := a.scanFilter(host)
	if err != nil {
		return err
	}
	start := newSpiderStart(a.store.Snapshot(), include)
	if len(start.roots) == 0 {
		return errors.New("Kanca hasn't captured anything on your targets yet: browse the site through Kanca first, so the spider knows where to start")
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.spiderMu.Lock()
	if a.spiderCancel != nil {
		a.spiderMu.Unlock()
		cancel()
		return errors.New("a crawl is already running")
	}
	a.spiderCancel, a.spiderStopped = cancel, false
	a.spiderMu.Unlock()

	run, session := a.runs.Add(1), a.session.Load()
	go func() {
		defer cancel()
		res := spider.Run(ctx, spider.Config{
			Seeds:            start.roots,
			Captured:         start.captured,
			Include:          include,
			Headers:          start.headersFor,
			MaxPages:         spiderMaxPages,
			InsecureUpstream: true,
			OnFlow: func(f *proxy.Flow) {
				if a.session.Load() == session {
					a.store.Add(f)
				}
			},
			OnProgress: func(p spider.Progress) {
				a.setSpiderProgress(&SpiderProgress{Run: run, Host: host, Fetched: p.Fetched, Queued: p.Queued, Max: spiderMaxPages, Current: p.Current})
			},
		})
		// Once it is said to be done, another one can start.
		a.spiderMu.Lock()
		stopped := a.spiderStopped || res.Stopped
		a.spiderCancel, a.spiderLast, a.spiderStopped = nil, nil, false
		a.spiderMu.Unlock()
		a.emit("spider:done", SpiderDone{
			Run: run, Host: host, Fetched: res.Fetched, Pages: res.Pages, Left: res.Left, Errors: res.Errors,
			Stopped: stopped, Capped: res.Capped, Max: spiderMaxPages, Skipped: res.Skipped,
		})
	}()
	return nil
}

// spiderStart is where a crawl starts.
type spiderStart struct {
	roots    []string      // of every site
	captured []*proxy.Flow // what needn't be fetched again, latest first
	headers  map[string]http.Header
}

func newSpiderStart(flows []*proxy.Flow, include func(authority string) bool) spiderStart {
	st := spiderStart{headers: map[string]http.Header{}}
	latest := slices.DeleteFunc(slices.Clone(flows), func(f *proxy.Flow) bool {
		return f.Error != "" || f.StatusCode == 0 || f.InProgress || !include(f.Host)
	})
	slices.Reverse(latest)
	// A site gets the headers of the latest request that the user's browser made
	// there, so its cookies are the freshest. The assistant may have sent any
	// headers, so its requests count only if there are no others.
	for _, by := range []string{"", proxy.ByAI} {
		for _, f := range latest {
			auth := strings.ToLower(f.Host)
			if tool := f.Highlight == proxy.ByAI || f.Highlight == proxy.BySpider; tool && f.Highlight != by {
				continue
			}
			if _, ok := st.headers[auth]; !ok {
				st.headers[auth] = f.Request.Headers.Clone()
			}
		}
	}
	for _, f := range latest {
		if root := f.Scheme + "://" + f.Host + "/"; !slices.Contains(st.roots, root) {
			st.roots = append(st.roots, root)
		}
		if strings.EqualFold(f.Method, http.MethodGet) && !worthRetrying(f, st.headersFor(f.Host)) {
			st.captured = append(st.captured, f)
		}
	}
	return st
}

func (st spiderStart) headersFor(authority string) http.Header {
	return st.headers[strings.ToLower(authority)]
}

// worthRetrying reports whether asking for f's page with headers may show more
// than was captured: it wasn't there because of a passing problem, or the
// cookies have changed since, as after logging in.
func worthRetrying(f *proxy.Flow, headers http.Header) bool {
	if f.StatusCode < 300 {
		return false
	}
	return f.StatusCode >= 500 || f.StatusCode == http.StatusTooManyRequests ||
		!slices.Equal(f.Request.Headers.Values("Cookie"), headers.Values("Cookie"))
}

// SpiderStatus returns the running crawl's progress, or nil, so a view opened
// mid-crawl can show it.
func (a *App) SpiderStatus() *SpiderProgress {
	a.spiderMu.Lock()
	defer a.spiderMu.Unlock()
	if a.spiderLast == nil {
		return nil
	}
	p := *a.spiderLast
	return &p
}

func (a *App) setSpiderProgress(p *SpiderProgress) {
	a.spiderMu.Lock()
	a.spiderLast = p
	a.spiderMu.Unlock()
	a.emit("spider:progress", *p)
}

// StopSpider stops a running crawl after the current request.
func (a *App) StopSpider() {
	a.spiderMu.Lock()
	defer a.spiderMu.Unlock()
	if a.spiderCancel != nil {
		a.spiderStopped = true
		a.spiderCancel()
	}
}
