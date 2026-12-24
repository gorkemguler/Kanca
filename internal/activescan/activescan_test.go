package activescan

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// vulnerableEcho reflects the "q" parameter verbatim and, for the "id"
// parameter, emits a fake MySQL error when the value contains a single quote —
// mimicking a reflected-XSS sink and an error-based SQLi sink for testing.
func vulnerableEcho() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near ''")
			return
		}
		fmt.Fprintf(w, "<html>results for %s</html>", r.URL.Query().Get("q"))
	}))
}

func TestActiveScanFindsReflectionAndSQL(t *testing.T) {
	srv := vulnerableEcho()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, InsecureUpstream: true,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	var reflected, sqli bool
	for _, f := range findings {
		if strings.Contains(f.Title, "Reflected input in q") {
			reflected = true
		}
		if strings.Contains(f.Title, "Possible SQL injection in id") {
			sqli = true
		}
	}
	if !reflected {
		t.Errorf("expected reflected-input finding; got %+v", findings)
	}
	if !sqli {
		t.Errorf("expected SQL-injection indicator; got %+v", findings)
	}
}

func TestActiveScanCleanTargetNoFindings(t *testing.T) {
	// A server that HTML-escapes input and never errors should yield nothing.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>static page, no reflection</html>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings on a clean target, got %+v", findings)
	}
}

func TestActiveScanNoParams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET / HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("no query params: expected no findings, got %+v", findings)
	}
}

func TestBeforeSendCountsAndLimitsRequests(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")

	var asked int64
	if _, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		BeforeSend: func() bool { asked++; return true },
	}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if asked == 0 || asked != hits.Load() {
		t.Fatalf("BeforeSend called %d times for %d requests", asked, hits.Load())
	}

	hits.Store(0)
	allowed := int64(3)
	_, _ = Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		BeforeSend: func() bool { allowed--; return allowed >= 0 },
	})
	if hits.Load() != 3 {
		t.Fatalf("a budget of 3 let %d requests through", hits.Load())
	}
	if _, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, BeforeSend: func() bool { return false },
	}); err == nil {
		t.Fatal("a scan with no budget should fail before sending anything")
	}
}

func TestActiveScanReadsCompressedResponses(t *testing.T) {
	// Real sites compress; findings must not depend on that.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		// A page long enough that gzip really compresses it (a tiny one is
		// stored verbatim, which would hide the bug this test guards against).
		fmt.Fprintf(zw, "<html>%s<p>results for %s</p></html>", strings.Repeat("<li>catalogue entry</li>", 200), r.URL.Query().Get("q"))
		zw.Close()
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "Reflected input in q") {
			return
		}
	}
	t.Fatalf("reflection behind gzip not found: %+v", findings)
}

// A browser asks for a page it has seen only if it changed. Repeated like that,
// the request gets an empty answer, and everything that is always on the page
// looks as if a probe had caused it.
func TestScanAsksForWholePages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" && (r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "") {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Header.Get("Range") != "" || r.Header.Get("X-Kept") != "yes" {
			t.Errorf("a probe was sent with the headers %v", r.Header)
		}
		fmt.Fprint(w, "<h1>What to do about: You have an error in your SQL syntax</h1>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := "GET /help?id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\nif-none-match: \"v1\"\r\nX-Kept: yes\r\nIf-Modified-Since: Thu, 24 Dec 2026 05:00:00 GMT\r\nRange: bytes=0-10\r\n\r\n"
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Errorf("false alarm: %s: %s", f.Title, f.Detail)
	}
}
