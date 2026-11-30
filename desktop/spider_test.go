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

func TestSpiderSeeds(t *testing.T) {
	html, js := http.Header{}, http.Header{}
	html.Set("Content-Type", "text/html; charset=utf-8")
	js.Set("Content-Type", "application/json")
	flow := func(method, host, path string, status int, resp http.Header, cookie, mark string) *proxy.Flow {
		req := http.Header{}
		if cookie != "" {
			req.Set("Cookie", cookie)
		}
		return &proxy.Flow{Method: method, Scheme: "https", Host: host, Path: path, URL: "https://" + host + path,
			StatusCode: status, Highlight: mark, Request: proxy.Message{Headers: req}, Response: proxy.Message{Headers: resp}}
	}
	flows := []*proxy.Flow{
		flow("GET", "shop.example:443", "/catalog", 200, html, "sid=old", ""),
		flow("GET", "shop.example:443", "/api/items", 200, js, "sid=old", ""),             // not a page
		flow("POST", "shop.example:443", "/cart", 200, html, "sid=new", ""),               // not fetched with GET
		flow("GET", "shop.example:443", "/missing", 404, html, "sid=new", ""),             // no links worth following
		flow("GET", "shop.example:443", "/spider-found", 200, html, "", spider.Highlight), // headers stay the operator's
		flow("GET", "other.example:443", "/", 200, html, "x=1", ""),                       // not a target
	}
	seeds, headers := spiderSeeds(flows, func(a string) bool { return a == "shop.example:443" })
	want := []string{"https://shop.example:443/", "https://shop.example:443/catalog", "https://shop.example:443/spider-found"}
	if strings.Join(seeds, " ") != strings.Join(want, " ") {
		t.Fatalf("seeds = %v, want %v", seeds, want)
	}
	if got := headers["shop.example:443"].Get("Cookie"); got != "sid=new" {
		t.Fatalf("cookie = %q, want the operator's latest (sid=new)", got)
	}
	if _, ok := headers["other.example:443"]; ok {
		t.Fatal("no headers for hosts that aren't targets")
	}
}
