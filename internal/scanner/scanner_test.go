package scanner

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func flow(id int64, scheme, host string, h http.Header) *proxy.Flow {
	return &proxy.Flow{
		ID: id, Scheme: scheme, Host: host, URL: scheme + "://" + host + "/",
		StatusCode: 200, Response: proxy.Message{Headers: h},
	}
}

func titles(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Title] = true
	}
	return m
}

func TestFindsMissingHeaders(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	// HTTPS HTML page with no hardening headers at all.
	s.Inspect(flow(1, "https", "example.com", h))

	got := titles(s.Findings())
	for _, want := range []string{
		"Missing X-Content-Type-Options",
		"Missing Content-Security-Policy",
		"Missing clickjacking protection",
		"Missing HSTS",
	} {
		if !got[want] {
			t.Errorf("expected finding %q; got %v", want, got)
		}
	}
}

func TestNoFalsePositivesWhenHardened(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", "max-age=63072000")
	s.Inspect(flow(1, "https", "secure.example.com", h))

	if fs := s.Findings(); len(fs) != 0 {
		t.Fatalf("expected no findings on hardened response, got %+v", fs)
	}
}

func TestInsecureCookieAndDedup(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Add("Set-Cookie", "sid=abc; Path=/")
	s.Inspect(flow(1, "https", "api.example.com", h))
	// Same host + same issue on another flow must not duplicate.
	s.Inspect(flow(2, "https", "api.example.com", h))

	got := titles(s.Findings())
	if !got["Cookie without HttpOnly"] || !got["Cookie without Secure"] {
		t.Fatalf("expected cookie findings, got %v", got)
	}
	// Dedup: exactly one HttpOnly finding despite two flows.
	count := 0
	for _, f := range s.Findings() {
		if f.Title == "Cookie without HttpOnly" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected dedup to 1 HttpOnly finding, got %d", count)
	}
}

func TestVersionDisclosureAndCallback(t *testing.T) {
	s := New()
	var fired int
	s.OnFinding(func(Finding) { fired++ })
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Server", "nginx/1.25.3")
	h.Set("Access-Control-Allow-Origin", "*")
	s.Inspect(flow(1, "http", "x.test", h))

	got := titles(s.Findings())
	if !got["Version disclosure via Server"] || !got["Permissive CORS"] {
		t.Fatalf("expected version + CORS findings, got %v", got)
	}
	if fired == 0 {
		t.Fatal("OnFinding callback never fired")
	}
}

func TestSameIssueDifferentPathsNotDeduped(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Add("Set-Cookie", "sid=abc; Path=/")
	a := flow(1, "https", "api.example.com", h)
	a.URL = "https://api.example.com/login"
	b := flow(2, "https", "api.example.com", h)
	b.URL = "https://api.example.com/profile"
	s.Inspect(a)
	s.Inspect(b)

	count := 0
	for _, f := range s.Findings() {
		if f.Title == "Cookie without HttpOnly" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 HttpOnly findings across paths, got %d (%+v)", count, s.Findings())
	}
}

// Every cookie counts, and a page is the same one whatever its query is.
func TestWhatIsTheSameFinding(t *testing.T) {
	s := New()
	at := func(id int64, url string, cookies ...string) {
		f := flow(id, "http", "example.com", http.Header{"Set-Cookie": cookies, "X-Content-Type-Options": {"nosniff"}})
		f.URL = url
		s.Inspect(f)
	}
	at(1, "http://example.com/p?id=1", "sid=1", "lang=tr")
	at(2, "http://example.com/p?id=2", "sid=2")
	at(3, "http://example.com/q", "sid=3")
	var got []string
	for _, f := range s.Findings() {
		got = append(got, fmt.Sprint(f.FlowID, f.Detail[strings.LastIndexByte(f.Detail, ' '):]))
	}
	if want := []string{"1 sid", "1 lang", "3 sid"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Nor are they found again after a project was opened.
	s.Restore(s.Findings())
	at(4, "http://example.com/p?id=3", "lang=en")
	if n := len(s.Findings()); n != 3 {
		t.Fatalf("%d findings after a restore, want 3", n)
	}
}

func TestVerdictsGoForOtherPages(t *testing.T) {
	s := New()
	next := int64(0)
	// inspect captures one more page and returns the state of its finding.
	inspect := func(h http.Header, body string) Status {
		next++
		f := flow(next, "http", "example.com", h)
		f.URL = fmt.Sprintf("http://example.com/%d", next)
		f.Response.Body = []byte(body)
		s.Inspect(f)
		fs := s.Findings()
		return fs[len(fs)-1].Status
	}
	last := func() []int64 { fs := s.Findings(); return []int64{fs[len(fs)-1].ID} }
	bare := http.Header{}

	if st := inspect(bare, ""); st != "" {
		t.Fatalf("the first is %q", st)
	}
	s.SetStatus(last(), StatusFalsePos)
	if st := inspect(bare, ""); st != StatusFalsePos {
		t.Fatalf("a dismissed problem came back as %q", st)
	}
	s.Restore(s.Findings())
	if st := inspect(bare, ""); st != StatusFalsePos {
		t.Fatalf("after a restore it came back as %q", st)
	}
	s.SetStatus(last(), StatusConfirmed)
	if st := inspect(bare, ""); st != "" && st != StatusNew {
		t.Fatalf("without a clear verdict it is %q", st)
	}
	var all []int64
	for _, f := range s.Findings() {
		all = append(all, f.ID)
	}
	s.SetStatus(all, StatusResolved)
	if st := inspect(bare, ""); st != "" {
		t.Fatalf("a resolved problem that is back is %q", st)
	}

	// A script on another page is another script.
	script, js := http.Header{"X-Content-Type-Options": {"nosniff"}, "Content-Type": {"application/javascript"}}, "el.innerHTML = location.hash"
	if st := inspect(script, js); st != "" {
		t.Fatalf("the first script is %q", st)
	}
	s.SetStatus(last(), StatusFalsePos)
	if st := inspect(script, js); st != "" {
		t.Fatalf("the script of another page is %q", st)
	}
}

func TestSetStatusWorkflow(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	s.Inspect(flow(1, "https", "example.com", h))
	fs := s.Findings()
	if len(fs) == 0 {
		t.Fatal("no findings to triage")
	}
	id := fs[0].ID
	if !s.SetStatus([]int64{id}, StatusConfirmed) {
		t.Fatal("SetStatus(confirmed) failed")
	}
	if got := s.Findings()[0].Status; got != StatusConfirmed {
		t.Fatalf("status = %q, want confirmed", got)
	}
	if s.SetStatus([]int64{id}, "bogus") {
		t.Fatal("SetStatus accepted an invalid status")
	}
	if s.SetStatus([]int64{999999}, StatusResolved) {
		t.Fatal("SetStatus accepted an unknown ID")
	}
}

func TestOnlyCompleteResponsesAreInspected(t *testing.T) {
	s := New()
	for name, f := range map[string]*proxy.Flow{
		"in progress":  {ID: 1, Scheme: "https", Host: "a", URL: "https://a/", StatusCode: 200, InProgress: true},
		"WebSocket":    {ID: 2, Scheme: "https", Host: "a", URL: "https://a/ws", StatusCode: 101},
		"tunnel":       {ID: 3, Scheme: "https", Host: "a", URL: "https://a", StatusCode: 200, Method: "CONNECT"},
		"failed":       {ID: 4, Scheme: "https", Host: "a", URL: "https://a/e", Error: "reset"},
		"nothing back": {ID: 5, Scheme: "https", Host: "a", URL: "https://a/n"},
	} {
		s.Inspect(f)
		s.Queue(f)
		s.Wait()
		if n := len(s.Findings()); n != 0 {
			t.Fatalf("%s: %d findings", name, n)
		}
	}
}

func TestQueuedFlowsAreInspectedInTheBackground(t *testing.T) {
	s := New()
	block := make(chan struct{})
	s.OnFinding(func(Finding) { <-block })
	for id := int64(1); id <= 3; id++ {
		s.Queue(&proxy.Flow{ID: id, Scheme: "http", Host: "a", URL: fmt.Sprintf("http://a/%d", id), StatusCode: 200})
	}
	close(block) // Queue returned although nothing could be reported yet
	s.Wait()
	if n := len(s.Findings()); n != 3 {
		t.Fatalf("%d findings, want one per page", n)
	}
}

// Findings of traffic that was cleared must not turn up afterwards.
func TestClearForgetsWhatIsQueued(t *testing.T) {
	s := New()
	reached, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.OnFinding(func(Finding) { once.Do(func() { close(reached); <-resume }) })
	for id := int64(1); id <= 50; id++ {
		s.Queue(&proxy.Flow{ID: id, Scheme: "http", Host: "a", URL: fmt.Sprintf("http://a/%d", id), StatusCode: 200})
	}
	<-reached
	s.Clear()
	close(resume)
	s.Wait()
	if n := len(s.Findings()); n != 0 {
		t.Fatalf("%d findings after Clear", n)
	}
}

func TestRestoreKeepsFindingsAsTheyWere(t *testing.T) {
	s := New()
	s.OnFinding(func(Finding) { t.Error("a saved finding isn't new") })
	s.Restore([]Finding{
		{ID: 4, Severity: High, Title: "SQL injection", Host: "a:443", URL: "https://a/x", FlowID: 9, Source: "ai", Status: StatusConfirmed},
		{Severity: Low, Title: "no ID", Host: "a"},
		{ID: 4, Severity: Low, Title: "same ID", Host: "a"},
	})
	got := s.Findings()
	if len(got) != 3 || got[0].ID != 4 || got[0].Source != "ai" || got[0].Status != StatusConfirmed || got[0].FlowID != 9 {
		t.Fatalf("restored %+v", got)
	}
	if got[1].ID != 5 || got[2].ID != 6 {
		t.Fatalf("IDs %d and %d, want new ones", got[1].ID, got[2].ID)
	}
	if s.Add(Finding{Severity: High, Title: "SQL injection", Host: "a:443", URL: "https://a/x"}) {
		t.Fatal("a saved finding was added again")
	}
	s.OnFinding(nil)
	if !s.Add(Finding{Severity: High, Title: "new", Host: "a"}) || s.Findings()[3].ID != 7 {
		t.Fatalf("a new finding should get the next ID: %+v", s.Findings())
	}
}
