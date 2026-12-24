package main

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/scanner"
)

func waitSiteScan(t *testing.T, a *App) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the site scan didn't finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestScanSiteStoredXSSOption(t *testing.T) {
	var mu sync.Mutex
	var entries []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/sign":
			_ = r.ParseForm()
			entries = append(entries, r.PostForm.Get("msg"))
			fmt.Fprint(w, "thanks")
		case "/book":
			fmt.Fprint(w, "<ul><li>"+strings.Join(entries, "</li><li>")+"</li></ul>")
		default:
			fmt.Fprint(w, html.EscapeString(r.URL.Query().Get("q")))
		}
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	scan := func(stored bool) []scanner.Finding {
		a := &App{store: history.New(0), scanner: scanner.New()}
		send := proxy.NewSender(proxy.SenderConfig{})
		for _, raw := range []string{
			"POST /sign HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\nmsg=hi",
			"GET /book HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		} {
			a.store.Add(send.Send(context.Background(), []byte(raw), "http", host))
		}
		a.AddTarget(host)
		if err := a.ScanSite(host, SiteScanOptions{IncludeUnsafe: true, StoredXSS: stored}); err != nil {
			t.Fatal(err)
		}
		waitSiteScan(t, a)
		return a.scanner.Findings()
	}

	hasStored := func(fs []scanner.Finding) bool {
		for _, f := range fs {
			if f.Title == "Possible stored XSS via msg" && strings.HasSuffix(f.URL, "/book") {
				return true
			}
		}
		return false
	}
	if fs := scan(false); hasStored(fs) {
		t.Fatal("the stored-XSS check is opt-in")
	}
	if fs := scan(true); !hasStored(fs) {
		t.Fatalf("expected a stored-XSS finding on /book, got %+v", fs)
	}
}

func TestStoredCheckPages(t *testing.T) {
	html, js := http.Header{}, http.Header{}
	html.Set("Content-Type", "text/html")
	js.Set("Content-Type", "application/json")
	mk := func(method, path string, status int, h http.Header, host string) *proxy.Flow {
		return &proxy.Flow{Method: method, Host: host, URL: "https://" + host + path, StatusCode: status, Response: proxy.Message{Headers: h}}
	}
	flows := []*proxy.Flow{
		mk("GET", "/book", 200, html, "a:443"),
		mk("GET", "/book", 200, html, "a:443"), // the same page twice
		mk("GET", "/api", 200, js, "a:443"),
		mk("POST", "/sign", 200, html, "a:443"),
		mk("GET", "/gone", 404, html, "a:443"),
		mk("GET", "/other", 200, html, "b:443"),
	}
	got := storedCheckPages(flows, func(h string) bool { return h == "a:443" })
	if len(got) != 1 || got[0].URL != "https://a:443/book" {
		t.Fatalf("check pages = %d, want just /book on a", len(got))
	}
	// Captured again, it is the later request that is repeated: its cookies are
	// the freshest.
	again := mk("GET", "/book", 200, html, "a:443")
	flows = append(flows, mk("GET", "/new", 200, html, "a:443"), again)
	got = storedCheckPages(flows, func(h string) bool { return h == "a:443" })
	if len(got) != 2 || got[0] != again || got[1].URL != "https://a:443/new" {
		t.Fatalf("after another visit: %v", got)
	}
}
