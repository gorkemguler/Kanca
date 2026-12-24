package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/scanner"
)

func TestScanSiteProbesTargetGETsOnly(t *testing.T) {
	var posts atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		fmt.Fprintf(w, "<p>results for %s</p>", r.URL.Query().Get("q"))
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a := &App{store: history.New(0), scanner: scanner.New()}
	send := proxy.NewSender(proxy.SenderConfig{})
	for _, raw := range []string{
		"GET /search?q=socks HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"POST /contact HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nmsg=hey",
	} {
		a.store.Add(send.Send(context.Background(), []byte(raw), "http", host))
	}
	posts.Store(0)

	if _, err := a.PlanSiteScan(host, SiteScanOptions{}); err == nil {
		t.Fatal("a host that isn't a target must not be scanned")
	}
	if _, err := a.PlanSiteScan("", SiteScanOptions{}); err == nil {
		t.Fatal("scanning all targets needs targets")
	}
	a.AddTarget(host)
	plan, err := a.PlanSiteScan(host, SiteScanOptions{})
	if err != nil || plan.Safe != 1 || plan.Unsafe != 1 {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	if all, err := a.PlanSiteScan("", SiteScanOptions{}); err != nil || all.Safe != 1 || all.Unsafe != 1 {
		t.Fatalf("plan for all targets = %+v, %v", all, err)
	}

	if err := a.ScanSite("", SiteScanOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.ScanSite(host, SiteScanOptions{}); err == nil {
		t.Fatal("a second scan should wait for the first")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site scan did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}

	var reflected bool
	for _, f := range a.scanner.Findings() {
		reflected = reflected || strings.Contains(f.Title, "Reflected input in q")
	}
	if !reflected {
		t.Fatalf("site scan should find the reflection, got %+v", a.scanner.Findings())
	}
	if n := posts.Load(); n != 0 {
		t.Fatalf("the contact form was submitted %d times without asking", n)
	}
}

func TestScanSiteUnsafeSubmitsOnce(t *testing.T) {
	var posts atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		fmt.Fprintf(w, "<p>hi %s</p>", r.URL.Query().Get("q"))
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a := &App{store: history.New(0), scanner: scanner.New()}
	send := proxy.NewSender(proxy.SenderConfig{})
	for _, raw := range []string{
		"GET /search?q=socks HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"POST /contact HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nmsg=hey",
	} {
		a.store.Add(send.Send(context.Background(), []byte(raw), "http", host))
	}
	a.AddTarget(host)

	// POST-only scratch returns 12 only because it counts the seed request
	// too; the scan itself is baseline + 10 probes = 11. Pinned
	// per-fixture: the double-plan bug would submit 22.
	before := posts.Load()
	if err := a.ScanSite(host, SiteScanOptions{IncludeUnsafe: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site scan did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// One form field x N probes: submitted more than zero, but each probe
	// submits exactly once. A single non-aggressive field takes baseline +
	// 10 probes = 11 requests; the count pins "each unsafe flow is planned
	// exactly once" (a duplicated plan would submit 22). If activescan gains
	// or loses a check, update this number deliberately.
	if n := posts.Load() - before; n != 11 {
		t.Fatalf("unsafe submissions = %d, want 11 (one plan, one pass)", n)
	}
}

// Whoever hears that a crawl or scan is done can start the next one right away,
// and can tell the two apart.
func TestTheNextRunCanStartOnceOneIsDone(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<p>hi</p>")
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a, _ := newTestApp(t, "")
	runs := make(chan int64, 4)
	var again sync.Map
	a.notify = func(name string, data any) {
		var start func() error
		switch d := data.(type) {
		case SpiderDone:
			runs <- d.Run
			start = func() error { return a.StartSpider(host) }
		case SiteScanDone:
			runs <- d.Run
			start = func() error { return a.ScanSite(host, SiteScanOptions{}) }
		}
		if start == nil {
			return
		}
		if _, ran := again.LoadOrStore(name, true); !ran {
			if a.SpiderStatus() != nil || a.SiteScanStatus() != nil {
				t.Errorf("%s, but it still has a status", name)
			}
			if err := start(); err != nil {
				t.Errorf("after %s: %v", name, err)
			}
		}
	}
	a.store.Add(proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte("GET /?q=1 HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), "http", host))
	a.AddTarget(host)
	next := func() int64 {
		select {
		case run := <-runs:
			return run
		case <-time.After(30 * time.Second):
			t.Fatal("it didn't end")
			return 0
		}
	}
	if err := a.StartSpider(host); err != nil {
		t.Fatal(err)
	}
	first, second := next(), next()
	if err := a.ScanSite(host, SiteScanOptions{}); err != nil {
		t.Fatal(err)
	}
	third, fourth := next(), next()
	if first >= second || second >= third || third >= fourth {
		t.Fatalf("runs %d, %d, %d, %d", first, second, third, fourth)
	}
}
