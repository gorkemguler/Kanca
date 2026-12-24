package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/scanner"
	"github.com/gorkemguler/kanca/internal/spider"
)

func TestStartSpiderRecordsTargetPages(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/products?id=1">p</a><a href="/account">me</a><a href="https://elsewhere.example/">x</a>`)
		case "/account":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "s3cret" {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `<a href="/account/orders">orders</a>`)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a := &App{store: history.New(0), scanner: scanner.New()}
	captured := proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(),
		[]byte("GET / HTTP/1.1\r\nHost: "+host+"\r\nCookie: sid=s3cret\r\n\r\n"), "http", host)
	a.store.Add(captured)

	if err := a.StartSpider(host); err == nil {
		t.Fatal("a host that isn't a target must not be crawled")
	}
	a.AddTarget(host)
	if err := a.StartSpider(host); err != nil {
		t.Fatal(err)
	}
	if err := a.StartSpider(""); err == nil {
		t.Fatal("a second crawl should wait for the first")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		a.spiderMu.Lock()
		running := a.spiderCancel != nil
		a.spiderMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the crawl didn't finish")
		}
		time.Sleep(20 * time.Millisecond)
	}

	got := map[string]bool{}
	for _, f := range a.store.Snapshot() {
		if f.Highlight == spider.Highlight {
			got[f.Path] = true
			if f.Host != host {
				t.Errorf("spider flow on %q, want %q", f.Host, host)
			}
		}
	}
	for _, want := range []string{"/", "/products?id=1", "/account", "/account/orders"} {
		if !got[want] {
			t.Errorf("the spider didn't record %s (got %v)", want, got)
		}
	}
	if a.SpiderStatus() != nil {
		t.Error("no progress should be reported once the crawl is done")
	}
}

func TestSpiderStart(t *testing.T) {
	type req struct {
		method, host, path string
		status             int
		cookie, by         string
	}
	var flows []*proxy.Flow
	for _, r := range []req{
		{"GET", "shop.example:443", "/account", 302, "sid=old", proxy.BySpider}, // before logging in
		{"GET", "shop.example:443", "/catalog", 200, "sid=old", ""},
		{"POST", "shop.example:443", "/cart", 200, "sid=new", ""},
		{"GET", "shop.example:443", "/missing", 404, "sid=new", ""},
		{"GET", "shop.example:443", "/busy", 503, "sid=new", ""},
		{"GET", "shop.example:443", "/found", 200, "sid=new", proxy.BySpider},
		{"GET", "shop.example:443", "/probed", 200, "sid=ai", proxy.ByAI},
		{"GET", "api.shop.example:443", "/v1", 200, "key=ai", proxy.ByAI},
		{"GET", "other.example:443", "/", 200, "x=1", ""},
	} {
		flows = append(flows, &proxy.Flow{Method: r.method, Scheme: "https", Host: r.host, Path: r.path, URL: "https://" + r.host + r.path,
			StatusCode: r.status, Highlight: r.by, Request: proxy.Message{Headers: http.Header{"Cookie": {r.cookie}}}})
	}
	st := newSpiderStart(flows, func(a string) bool { return strings.HasSuffix(a, "shop.example:443") })

	if got, want := strings.Join(st.roots, " "), "https://api.shop.example:443/ https://shop.example:443/"; got != want {
		t.Errorf("roots = %s, want %s", got, want)
	}
	var captured []string
	for _, f := range st.captured {
		captured = append(captured, f.Path)
	}
	// Not /account, which may answer now, nor /busy, nor what wasn't a GET.
	if got, want := strings.Join(captured, " "), "/v1 /probed /found /missing /catalog"; got != want {
		t.Errorf("captured = %s, want %s", got, want)
	}
	for host, want := range map[string]string{
		"SHOP.example:443":     "sid=new", // the latest the user's browser sent
		"api.shop.example:443": "key=ai",  // there is nothing else
		"other.example:443":    "",        // not a target
	} {
		if got := st.headersFor(host).Get("Cookie"); got != want {
			t.Errorf("the cookie for %s = %q, want %q", host, got, want)
		}
	}
}
