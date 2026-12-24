// Package scanner runs lightweight passive checks over captured flows and
// surfaces security-relevant findings (missing hardening headers, insecure
// cookies, version disclosure, permissive CORS). Passive means it only
// inspects traffic the operator already generated — it never sends requests of
// its own.
package scanner

import (
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// Severity ranks a finding.
type Severity string

const (
	Info   Severity = "info"
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

// Finding is one detected issue.
type Finding struct {
	ID       int64    `json:"id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Host     string   `json:"host"`
	URL      string   `json:"url"`
	FlowID   int64    `json:"flowId"`
	// Source is "ai" for findings an AI assistant recorded through the MCP
	// endpoint; empty for Kanca's own scanners.
	Source string `json:"source,omitempty"`
	// Status is the operator's triage state. Empty means "new".
	Status Status `json:"status,omitempty"`
}

// Status is a finding's triage state in the findings workflow.
type Status string

const (
	StatusNew       Status = "new"
	StatusConfirmed Status = "confirmed"
	StatusResolved  Status = "resolved"
	StatusFalsePos  Status = "false-positive"
)

// Scanner accumulates de-duplicated findings across inspected flows.
type Scanner struct {
	mu       sync.Mutex
	seq      int64
	seen     map[string]bool
	findings []*Finding
	// verdicts holds the triage state of problems whose findings all have the
	// same one, by issueKey.
	verdicts map[string]Status
	onFind   func(Finding)
	// epoch counts how often the findings were cleared or replaced. What was
	// queued before that belongs to traffic that is gone.
	epoch int

	queue   []queued
	working bool       // a goroutine is going through the queue
	idle    *sync.Cond // signals that it is done
}

type queued struct {
	flow  *proxy.Flow
	epoch int
}

// New returns an empty scanner.
func New() *Scanner {
	s := &Scanner{seen: make(map[string]bool)}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// OnFinding registers a callback fired once per newly recorded finding.
func (s *Scanner) OnFinding(fn func(Finding)) {
	s.mu.Lock()
	s.onFind = fn
	s.mu.Unlock()
}

// candidate is a potential finding before host/dedup context is attached.
type candidate struct {
	sev    Severity
	title  string
	detail string
	// page says that it is about the content of this page. Others are about how
	// the site is set up.
	page bool
}

// Queue has f inspected in the background, so whoever captured it doesn't wait
// for the checks. Flows are inspected in the order they were queued.
func (s *Scanner) Queue(f *proxy.Flow) {
	if !inspectable(f) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue = append(s.queue, queued{f, s.epoch})
	if !s.working {
		s.working = true
		go s.work()
	}
}

// Wait returns once everything queued so far has been inspected.
func (s *Scanner) Wait() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.working {
		s.idle.Wait()
	}
}

// work inspects what is queued and ends when nothing is left.
func (s *Scanner) work() {
	for {
		s.mu.Lock()
		if len(s.queue) == 0 {
			s.working = false
			s.idle.Broadcast()
			s.mu.Unlock()
			return
		}
		batch := s.queue
		s.queue = nil
		s.mu.Unlock()
		for _, q := range batch {
			s.inspect(q.flow, q.epoch)
		}
	}
}

// inspectable reports whether f is a complete response to a request. A tunnel
// or a WebSocket handshake has no content that the checks are about.
func inspectable(f *proxy.Flow) bool {
	return f != nil && f.Error == "" && !f.InProgress && f.StatusCode >= 200 && f.Method != http.MethodConnect
}

// Inspect runs the passive checks against a completed flow and records any new
// findings: one for each problem on each page, whatever the page's query is.
func (s *Scanner) Inspect(f *proxy.Flow) {
	if !inspectable(f) {
		return
	}
	s.mu.Lock()
	epoch := s.epoch
	s.mu.Unlock()
	s.inspect(f, epoch)
}

func (s *Scanner) inspect(f *proxy.Flow, epoch int) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("scanner: panic inspecting %s: %v\n%s", f.URL, r, debug.Stack())
		}
	}()
	cands := runChecks(f)
	if len(cands) == 0 {
		return
	}

	s.mu.Lock()
	if s.epoch != epoch {
		s.mu.Unlock()
		return
	}
	var fresh []Finding
	for _, c := range cands {
		fnd := &Finding{
			Severity: c.sev, Title: c.title, Detail: c.detail,
			Host: f.Host, URL: f.URL, FlowID: f.ID,
		}
		key := pageKey(*fnd)
		if s.seen[key] {
			continue
		}
		s.seen[key] = true
		s.seq++
		fnd.ID = s.seq
		// What the user decided about a site's set-up goes for its other pages
		// too, unless it was resolved: then it is back.
		if st := s.verdicts[issueKey(*fnd)]; !c.page && st != StatusResolved {
			fnd.Status = st
		}
		s.findings = append(s.findings, fnd)
		fresh = append(fresh, *fnd)
	}
	cb := s.onFind
	s.mu.Unlock()

	if cb != nil {
		for _, fnd := range fresh {
			cb(fnd)
		}
	}
}

// Add records an externally-produced finding (e.g. from the active scanner)
// through the same dedup pipeline as passive checks, so it appears in the same
// list and fires OnFinding. The finding's ID is assigned here. It returns
// false when a matching finding (same severity, title, host and URL) already exists.
func (s *Scanner) Add(f Finding) bool {
	key := dedupKey(f)

	s.mu.Lock()
	if s.seen[key] {
		s.mu.Unlock()
		return false
	}
	s.seen[key] = true
	s.seq++
	f.ID = s.seq
	stored := f
	s.findings = append(s.findings, &stored)
	cb := s.onFind
	s.mu.Unlock()

	if cb != nil {
		cb(stored)
	}
	return true
}

// Findings returns a copy of all recorded findings.
func (s *Scanner) Findings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, len(s.findings))
	for i, f := range s.findings {
		out[i] = *f
	}
	return out
}

// SetStatus moves findings through the triage workflow. Empty status means
// "new". It returns false for an invalid status or when it doesn't know any of
// them.
func (s *Scanner) SetStatus(ids []int64, st Status) bool {
	switch st {
	case "", StatusNew, StatusConfirmed, StatusResolved, StatusFalsePos:
	default:
		return false
	}
	want := make(map[int64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	known := false
	for _, f := range s.findings {
		if want[f.ID] {
			f.Status = st
			known = true
		}
	}
	s.judge()
	return known
}

// judge works out which problems have the same verdict everywhere.
func (s *Scanner) judge() {
	s.verdicts = make(map[string]Status)
	for _, f := range s.findings {
		key := issueKey(*f)
		if st, known := s.verdicts[key]; known && st != f.Status {
			s.verdicts[key] = StatusNew
		} else {
			s.verdicts[key] = f.Status
		}
	}
}

// issueKey identifies a problem of a host, wherever it was found there.
func issueKey(f Finding) string {
	return string(f.Severity) + "|" + f.Title + "|" + hostOnly(f.Host) + "|" + f.Detail
}

// pageKey identifies what a passive check found on a page.
func pageKey(f Finding) string {
	page, _, _ := strings.Cut(f.URL, "?")
	return issueKey(f) + "|" + page
}

// dedupKey identifies what a scan or an assistant found: it words the same
// issue differently each time, with a time it measured for example.
func dedupKey(f Finding) string {
	return string(f.Severity) + "|" + f.Title + "|" + hostOnly(f.Host) + "|" + f.URL
}

// Clear discards all findings and dedup state.
func (s *Scanner) Clear() { s.Restore(nil) }

// Restore replaces all findings with ones saved earlier, as they were: with
// their source and triage state. Subscribers aren't notified.
func (s *Scanner) Restore(saved []Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	s.queue = nil
	s.findings = make([]*Finding, 0, len(saved))
	s.seen = make(map[string]bool, len(saved))
	ids := make(map[int64]bool, len(saved))
	for _, f := range saved {
		s.seq = max(s.seq, f.ID)
	}
	for _, f := range saved {
		if f.ID <= 0 || ids[f.ID] {
			s.seq++
			f.ID = s.seq
		}
		ids[f.ID] = true
		s.seen[dedupKey(f)], s.seen[pageKey(f)] = true, true
		s.findings = append(s.findings, &f)
	}
	s.judge()
}

var versionRe = regexp.MustCompile(`\d+(\.\d+)+`)

// runChecks is the passive rule set. Each returns zero or more candidates.
func runChecks(f *proxy.Flow) []candidate {
	h := f.Response.Headers
	var out []candidate
	isHTML := strings.Contains(strings.ToLower(h.Get("Content-Type")), "text/html")
	isHTTPS := f.Scheme == "https"

	if h.Get("X-Content-Type-Options") == "" {
		out = append(out, candidate{sev: Low, title: "Missing X-Content-Type-Options",
			detail: "Response has no 'X-Content-Type-Options: nosniff'; browsers may MIME-sniff the body."})
	}
	if isHTML && h.Get("Content-Security-Policy") == "" {
		out = append(out, candidate{sev: Medium, title: "Missing Content-Security-Policy",
			detail: "HTML response has no Content-Security-Policy header, weakening XSS mitigation."})
	}
	if isHTML && h.Get("X-Frame-Options") == "" &&
		!strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		out = append(out, candidate{sev: Low, title: "Missing clickjacking protection",
			detail: "No X-Frame-Options and no CSP frame-ancestors directive; page may be framed."})
	}
	if isHTTPS && h.Get("Strict-Transport-Security") == "" {
		out = append(out, candidate{sev: Medium, title: "Missing HSTS",
			detail: "HTTPS response has no Strict-Transport-Security header."})
	}
	for _, c := range h.Values("Set-Cookie") {
		lc := strings.ToLower(c)
		if !strings.Contains(lc, "httponly") {
			out = append(out, candidate{sev: Low, title: "Cookie without HttpOnly",
				detail: "A Set-Cookie is missing the HttpOnly flag: " + cookieName(c)})
		}
		if isHTTPS && !strings.Contains(lc, "secure") {
			out = append(out, candidate{sev: Low, title: "Cookie without Secure",
				detail: "A Set-Cookie over HTTPS is missing the Secure flag: " + cookieName(c)})
		}
	}
	if acao := h.Get("Access-Control-Allow-Origin"); acao == "*" {
		out = append(out, candidate{sev: Info, title: "Permissive CORS",
			detail: "Access-Control-Allow-Origin is '*', allowing any origin to read responses."})
	}
	for _, hdr := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := h.Get(hdr); v != "" && versionRe.MatchString(v) {
			out = append(out, candidate{sev: Info, title: "Version disclosure via " + hdr,
				detail: hdr + " header reveals software version: " + v})
		}
	}
	out = append(out, domXSS(f)...)
	return out
}

func cookieName(setCookie string) string {
	if i := strings.IndexByte(setCookie, '='); i > 0 {
		return strings.TrimSpace(setCookie[:i])
	}
	return "(unnamed)"
}

func hostOnly(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}
