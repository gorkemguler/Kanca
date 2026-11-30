package spider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// site is a small target with one feature per path. hits counts every request
// by path and query.
type site struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newSite(t *testing.T) *site {
	s := &site{hits: map[string]int{}}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		page(w, `
<a href="/about">About</a>
<a href="/products?id=1">1</a><a href="/products?id=2">2</a><a href="/products?id=3">3</a>
<a href="/products?id=4">4</a><a href="/products?id=5">5</a>
<a href="/account/logout">Log out</a>
<a href="https://outside.example/x">elsewhere</a>
<a href="/style.css">css</a>
<a href="/old">moved</a>
<iframe src="/frame"></iframe>
<form action="/search"><input name="q"><input type="hidden" name="cat" value="all"></form>
<form action="/contact" method="post"><input name="email"></form>
<!-- <a href="/in-comment"> -->`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) { page(w, `<a href="/deep/1">deeper</a>`) })
	mux.HandleFunc("/deep/", func(w http.ResponseWriter, r *http.Request) {
		var n int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/deep/"), "%d", &n)
		page(w, fmt.Sprintf(`<a href="/deep/%d">deeper</a>`, n+1))
	})
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/new", http.StatusFound) })
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<urlset><url><loc>http://%s/unlinked</loc></url></urlset>`, r.Host)
	})
	mux.HandleFunc("/members", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "abc" {
			page(w, `<a href="/members/area">members only</a>`)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	for _, p := range []string{"/products", "/frame", "/search", "/new", "/unlinked", "/login", "/members/area", "/contact", "/account/logout", "/style.css", "/in-comment"} {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { page(w, "ok") })
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		s.mu.Lock()
		s.hits[key]++
		s.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *site) authority() string { return strings.TrimPrefix(s.URL, "http://") }

func (s *site) fetched() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.hits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *site) count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[key]
}

func crawl(t *testing.T, s *site, mod func(*Config)) (Result, []*proxy.Flow) {
	t.Helper()
	var mu sync.Mutex
	var flows []*proxy.Flow
	cfg := Config{
		Seeds:   []string{s.URL + "/"},
		Include: func(a string) bool { return a == s.authority() },
		OnFlow: func(f *proxy.Flow) {
			mu.Lock()
			flows = append(flows, f)
			mu.Unlock()
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	return Run(context.Background(), cfg), flows
}

func TestCrawlFollowsLinksWithinScope(t *testing.T) {
	s := newSite(t)
	res, flows := crawl(t, s, func(c *Config) { c.MaxDepth = 2 })

	for _, want := range []string{
		"/", "/about", "/products?id=1", "/products?id=2", "/products?id=3",
		"/frame", "/search?cat=all&q=kanca", "/old", "/new", "/sitemap.xml", "/unlinked", "/deep/1",
	} {
		if s.count(want) != 1 {
			t.Errorf("%s fetched %d times, want once", want, s.count(want))
		}
	}
	for _, never := range []string{
		"/products?id=4", "/products?id=5", // the shape had its share
		"/account/logout", // would end the session
		"/contact",        // a POST form
		"/style.css",      // static
		"/in-comment",     // not a link
		"/deep/2",         // beyond MaxDepth
	} {
		if s.count(never) != 0 {
			t.Errorf("%s should not have been fetched", never)
		}
	}
	if res.Fetched != len(flows) || res.Fetched != len(s.fetched()) || res.Errors != 0 {
		t.Errorf("result %+v, %d flows, %d distinct requests", res, len(flows), len(s.fetched()))
	}
	for _, f := range flows {
		if f.Highlight != Highlight || f.Comment != Comment {
			t.Fatalf("flow %s isn't marked as the spider's", f.URL)
		}
		if f.Method != http.MethodGet {
			t.Fatalf("the spider sent %s %s; it only sends GET", f.Method, f.URL)
		}
		if f.Host != s.authority() {
			t.Fatalf("flow host %q, want %q like a captured flow", f.Host, s.authority())
		}
	}
}

func TestCrawlSendsCapturedHeaders(t *testing.T) {
	s := newSite(t)
	crawl(t, s, func(c *Config) {
		c.Seeds = []string{s.URL + "/members"}
		c.Headers = func(a string) http.Header {
			if a != s.authority() {
				return nil
			}
			return http.Header{"Cookie": {"session=abc"}, "If-None-Match": {`"stale"`}, "Content-Length": {"42"}}
		}
	})
	if s.count("/members/area") != 1 {
		t.Fatalf("the session cookie should reach the members area; fetched %v", s.fetched())
	}
	if s.count("/login") != 0 {
		t.Fatal("with the cookie, the members page shouldn't redirect to login")
	}
}

func TestCrawlCaps(t *testing.T) {
	s := newSite(t)
	res, _ := crawl(t, s, func(c *Config) { c.MaxPages = 4 })
	if res.Fetched != 4 || len(s.fetched()) != 4 || !res.Capped || res.Stopped {
		t.Fatalf("MaxPages 4: %+v (%v)", res, s.fetched())
	}

	s2 := newSite(t)
	crawl(t, s2, func(c *Config) { c.Seeds = []string{s2.URL + "/about"}; c.MaxDepth = 3 })
	// /about -> /deep/1 -> /deep/2 -> /deep/3 is three links away.
	if s2.count("/deep/3") != 1 || s2.count("/deep/4") != 0 {
		t.Fatalf("MaxDepth 3 from /about should reach /deep/3 but not /deep/4: %v", s2.fetched())
	}
}

func TestCrawlStops(t *testing.T) {
	s := newSite(t)
	n := 0
	res, _ := crawl(t, s, func(c *Config) { c.BeforeSend = func() bool { n++; return n <= 2 } })
	if !res.Stopped || res.Capped || res.Fetched != 2 {
		t.Fatalf("a budget of 2: %+v", res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res = Run(ctx, Config{Seeds: []string{s.URL + "/"}, Include: func(string) bool { return true }})
	if !res.Stopped || res.Fetched != 0 {
		t.Fatalf("a cancelled crawl: %+v", res)
	}
}

func TestCrawlIgnoresSeedsOutOfScope(t *testing.T) {
	s := newSite(t)
	res, _ := crawl(t, s, func(c *Config) { c.Include = func(string) bool { return false } })
	if res.Fetched != 0 || len(s.fetched()) != 0 {
		t.Fatalf("nothing is in scope, yet %v was fetched", s.fetched())
	}
	if _, err := url.Parse(s.URL); err != nil {
		t.Fatal(err)
	}
}
