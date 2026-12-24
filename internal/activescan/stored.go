package activescan

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"strings"

	"github.com/gorkemguler/kanca/internal/action"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/scanner"
)

// The stored-input check finds input that an application keeps and shows on
// another page, which is how stored XSS arises. It puts a unique marker in
// every parameter of the Inject requests, then fetches the Check pages again
// and looks for the markers. A marker whose fake tag comes back unescaped is
// a stored-XSS lead; one that comes back encoded only shows where the input
// ends up. Markers stay in the application (a posted comment keeps its text),
// and nothing in them runs.

// StoredConfig describes one stored-input check.
type StoredConfig struct {
	// Inject are the requests whose parameters get a marker: typically the
	// ones a site scan probes. State-changing ones store the most.
	Inject []*proxy.Flow
	// Check are the pages fetched afterwards to find the markers: typically
	// the GET pages captured on the targets. Those whose URL looks like it logs
	// out or changes something are left out.
	Check []*proxy.Flow
	// MaxInjections and MaxChecks cap the requests of each phase (default 200).
	MaxInjections int
	MaxChecks     int
	// SkipQuery, SkipBody and SkipJSON leave those insertion points out.
	SkipQuery, SkipBody, SkipJSON bool
	InsecureUpstream              bool
	// BeforeSend, if set, is called before every request; returning false
	// ends the check.
	BeforeSend func() bool
	// OnProgress is called before each request.
	OnProgress func(StoredProgress)
}

// StoredProgress reports a stored-input check in flight.
type StoredProgress struct {
	// Phase is "inject" while markers go out, then "check".
	Phase   string
	Done    int
	Total   int
	Current string
}

const (
	storedPrefix = "kst"
	// storedSuffix follows each marker: the characters that matter in HTML,
	// as a tag no browser knows. Seeing it back as markup is the XSS signal.
	storedSuffix = `"'<kx>`
)

var storedTokenRe = regexp.MustCompile(storedPrefix + `[0-9a-f]{10}`)

type plant struct {
	flow         *proxy.Flow
	label, where string
}

// StoredXSS runs the check and returns its findings, one per marker and page
// it shows on. It stops early when ctx ends or BeforeSend refuses.
func StoredXSS(ctx context.Context, cfg StoredConfig) []scanner.Finding {
	if cfg.MaxInjections <= 0 {
		cfg.MaxInjections = 200
	}
	if cfg.MaxChecks <= 0 {
		cfg.MaxChecks = 200
	}
	sender := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: cfg.InsecureUpstream, KeepAlive: true})
	defer sender.Close()
	refused := false
	send := func(raw []byte, scheme, host string) *proxy.Flow {
		if cfg.BeforeSend != nil && !cfg.BeforeSend() {
			refused = true
			return nil
		}
		f := sender.Send(ctx, raw, scheme, host)
		if f.Error != "" {
			return nil
		}
		return f
	}
	progress := func(phase string, done, total int, current string) {
		if cfg.OnProgress != nil {
			cfg.OnProgress(StoredProgress{Phase: phase, Done: done, Total: total, Current: current})
		}
	}

	type job struct {
		flow *proxy.Flow
		ip   insertionPoint
	}
	var jobs []job
collect:
	for _, f := range cfg.Inject {
		req, err := proxy.ParseRawRequest(wholeAnswer(f.Request.Raw), f.Scheme, f.Host)
		if err != nil {
			continue
		}
		for _, ip := range filterPoints(collectPoints(req, readBody(req), 50), cfg.SkipQuery, cfg.SkipBody, cfg.SkipJSON) {
			if len(jobs) >= cfg.MaxInjections {
				break collect
			}
			jobs = append(jobs, job{f, ip})
		}
	}

	plants := map[string]plant{}
	for i, j := range jobs {
		if ctx.Err() != nil || refused {
			break
		}
		progress("inject", i, len(jobs), j.flow.Method+" "+j.flow.Path)
		token := storedPrefix + fmt.Sprintf("%010x", rand.Uint64()&(1<<40-1))
		if send(j.ip.build(token+storedSuffix), j.flow.Scheme, j.flow.Host) != nil {
			plants[token] = plant{flow: j.flow, label: j.ip.label, where: j.ip.where}
		}
	}
	if len(plants) == 0 {
		return nil
	}

	var checks []*proxy.Flow
	seen := map[string]bool{}
	for _, c := range cfg.Check {
		if len(checks) >= cfg.MaxChecks {
			break
		}
		if seen[c.URL] {
			continue
		}
		seen[c.URL] = true
		if u, err := url.Parse(c.URL); err == nil && (action.EndsSession(u) || action.Changes(u)) {
			continue
		}
		checks = append(checks, c)
	}
	var findings []scanner.Finding
	reported := map[string]bool{}
	for i, c := range checks {
		if ctx.Err() != nil || refused {
			break
		}
		progress("check", i, len(checks), c.Method+" "+c.Path)
		f := send(wholeAnswer(c.Request.Raw), c.Scheme, c.Host)
		if f == nil {
			continue
		}
		body := f.Response.DecodedBodyString()
		for _, loc := range storedTokenRe.FindAllStringIndex(body, -1) {
			token := body[loc[0]:loc[1]]
			p, ok := plants[token]
			if !ok || reported[token+" "+c.URL] {
				continue
			}
			reported[token+" "+c.URL] = true
			tail := body[loc[1]:min(loc[1]+len(storedSuffix)+16, len(body))]
			from := p.flow.Method + " " + p.flow.URL
			fnd := scanner.Finding{Host: c.Host, URL: c.URL, FlowID: p.flow.ID}
			if strings.Contains(tail, "<kx>") {
				fnd.Severity = scanner.High
				fnd.Title = "Possible stored XSS via " + p.label
				fnd.Detail = "A marker sent in " + p.where + " parameter '" + p.label + "' of " + from +
					" came back on " + c.URL + " with its <kx> tag unescaped: the application stores the input and writes it into that page as markup. Verify for stored XSS."
			} else {
				fnd.Severity = scanner.Info
				fnd.Title = "Stored input from " + p.label
				fnd.Detail = "A marker sent in " + p.where + " parameter '" + p.label + "' of " + from +
					" is shown on " + c.URL + ", encoded or filtered there. The input is stored; check how it's written in other places, such as attributes and scripts."
			}
			findings = append(findings, fnd)
		}
	}
	return findings
}
