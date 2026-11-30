package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/spider"
)

// spiderMaxPages caps the requests one crawl sends.
const spiderMaxPages = 200

// SpiderProgress is emitted as "spider:progress" after each request.
type SpiderProgress struct {
	Host    string `json:"host"`
	Fetched int    `json:"fetched"`
	Queued  int    `json:"queued"`
	Max     int    `json:"max"`
	Current string `json:"current"`
}

// SpiderDone is emitted as "spider:done" when a crawl ends.
type SpiderDone struct {
	Host    string `json:"host"`
	Fetched int    `json:"fetched"`
	Pages   int    `json:"pages"`
	Errors  int    `json:"errors"`
	Stopped bool   `json:"stopped"`
	// Capped is true when the request cap ran out with pages left to visit.
	Capped bool `json:"capped"`
	Max    int  `json:"max"`
}

// StartSpider crawls host (host:port, as the site map shows it), which must be
// a target, or every target when host is "", in the background. It starts
// from each site's root and the HTML pages already captured there, sends
// their cookies so pages behind a login are reached, and records what it
// fetches in Proxy History, marked as the spider's. Progress arrives as
// spider:progress events, then spider:done.
func (a *App) StartSpider(host string) error {
	include, err := a.scanFilter(host)
	if err != nil {
		return err
	}
	seeds, headers := spiderSeeds(a.store.Snapshot(), include)
	if len(seeds) == 0 {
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

	go func() {
		defer func() {
			a.spiderMu.Lock()
			a.spiderCancel, a.spiderLast, a.spiderStopped = nil, nil, false
			a.spiderMu.Unlock()
			cancel()
		}()
		res := spider.Run(ctx, spider.Config{
			Seeds:            seeds,
			Include:          include,
			Headers:          func(authority string) http.Header { return headers[strings.ToLower(authority)] },
			MaxPages:         spiderMaxPages,
			InsecureUpstream: true,
			OnFlow:           func(f *proxy.Flow) { a.store.Add(f) },
			OnProgress: func(p spider.Progress) {
				a.setSpiderProgress(&SpiderProgress{Host: host, Fetched: p.Fetched, Queued: p.Queued, Max: spiderMaxPages, Current: p.Current})
			},
		})
		a.spiderMu.Lock()
		stopped := a.spiderStopped || res.Stopped
		a.spiderMu.Unlock()
		a.emit("spider:done", SpiderDone{
			Host: host, Fetched: res.Fetched, Pages: res.Pages, Errors: res.Errors,
			Stopped: stopped, Capped: res.Capped, Max: spiderMaxPages,
		})
	}()
	return nil
}

// spiderSeeds picks where a crawl starts: every included site's root, plus
// the HTML pages captured there (their links are what the spider follows).
// Each site's headers come from the latest request the operator made there
// rather than the spider, so its cookies are the freshest.
func spiderSeeds(flows []*proxy.Flow, include func(authority string) bool) ([]string, map[string]http.Header) {
	var seeds []string
	seen := map[string]bool{}
	headers := map[string]http.Header{}
	add := func(u string) {
		if !seen[u] {
			seen[u] = true
			seeds = append(seeds, u)
		}
	}
	for _, f := range flows {
		if f.Error != "" || f.StatusCode == 0 || !include(f.Host) {
			continue
		}
		auth := strings.ToLower(f.Host)
		if f.Highlight != spider.Highlight {
			headers[auth] = f.Request.Headers.Clone()
		}
		add(f.Scheme + "://" + f.Host + "/")
		ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
		if strings.EqualFold(f.Method, http.MethodGet) && f.StatusCode == http.StatusOK && strings.Contains(ct, "html") {
			add(f.URL)
		}
	}
	return seeds, headers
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
