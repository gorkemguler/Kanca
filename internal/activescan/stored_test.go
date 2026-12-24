package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/scanner"
)

// guestbook stores what it's sent: a POSTed message unescaped, the name
// escaped, JSON notes unescaped, and a search that only reflects.
func guestbook(t *testing.T) (*httptest.Server, *sync.Mutex, *int) {
	var mu sync.Mutex
	var entries, notes []string
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/sign":
			_ = r.ParseForm()
			posts++
			entries = append(entries, "<li><b>"+html.EscapeString(r.PostForm.Get("name"))+"</b>: "+r.PostForm.Get("msg")+"</li>")
			fmt.Fprint(w, "thanks")
		case "/book":
			fmt.Fprint(w, "<ul>"+strings.Join(entries, "")+"</ul>")
		case "/api/notes":
			var n struct{ Text string }
			_ = json.NewDecoder(r.Body).Decode(&n)
			notes = append(notes, n.Text)
			fmt.Fprint(w, `{"ok":true}`)
		case "/notes":
			fmt.Fprint(w, "<div>"+strings.Join(notes, "<br>")+"</div>")
		case "/search":
			fmt.Fprintf(w, "<p>results for %s</p>", r.URL.Query().Get("q"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &posts
}

func captured(t *testing.T, srv *httptest.Server, raw string) *proxy.Flow {
	t.Helper()
	host := strings.TrimPrefix(srv.URL, "http://")
	f := proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte(strings.ReplaceAll(raw, "HOST", host)), "http", host)
	if f.Error != "" {
		t.Fatal(f.Error)
	}
	return f
}

func TestStoredXSSFindsStoredAndEncodedInput(t *testing.T) {
	srv, _, _ := guestbook(t)
	sign := captured(t, srv, "POST /sign HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nname=ann&msg=hi")
	note := captured(t, srv, "POST /api/notes HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"text\":\"a\"}")
	search := captured(t, srv, "GET /search?q=socks HTTP/1.1\r\nHost: HOST\r\n\r\n")
	book := captured(t, srv, "GET /book HTTP/1.1\r\nHost: HOST\r\n\r\n")
	notes := captured(t, srv, "GET /notes HTTP/1.1\r\nHost: HOST\r\n\r\n")

	found := StoredXSS(context.Background(), StoredConfig{
		Inject: []*proxy.Flow{sign, note, search},
		Check:  []*proxy.Flow{book, notes, search, book}, // a repeat is fetched once
	})
	got := map[string]scanner.Finding{}
	for _, f := range found {
		got[f.Title] = f
	}
	if f, ok := got["Possible stored XSS via msg"]; !ok || f.Severity != scanner.High || f.URL != book.URL || f.FlowID != sign.ID {
		t.Errorf("msg is stored unescaped on /book: got %+v", got)
	}
	if f, ok := got["Stored input from name"]; !ok || f.Severity != scanner.Info || f.URL != book.URL {
		t.Errorf("name is stored but encoded: got %+v", got)
	}
	if f, ok := got["Possible stored XSS via text"]; !ok || f.URL != notes.URL {
		t.Errorf("the JSON note is stored unescaped on /notes: got %+v", got)
	}
	for title := range got {
		if strings.HasSuffix(title, " q") {
			t.Errorf("search only reflects, it doesn't store: %s", title)
		}
	}
	if len(found) != 3 {
		t.Errorf("want exactly 3 findings, got %d: %+v", len(found), found)
	}
}

func TestStoredXSSRespectsBudgetAndCaps(t *testing.T) {
	srv, mu, posts := guestbook(t)
	sign := captured(t, srv, "POST /sign HTTP/1.1\r\nHost: HOST\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nname=ann&msg=hi")
	book := captured(t, srv, "GET /book HTTP/1.1\r\nHost: HOST\r\n\r\n")
	mu.Lock()
	*posts = 0
	mu.Unlock()

	// One injection only: the first parameter gets its marker.
	StoredXSS(context.Background(), StoredConfig{Inject: []*proxy.Flow{sign}, Check: []*proxy.Flow{book}, MaxInjections: 1})
	mu.Lock()
	n := *posts
	*posts = 0
	mu.Unlock()
	if n != 1 {
		t.Fatalf("MaxInjections 1 sent %d posts", n)
	}

	sent := 0
	found := StoredXSS(context.Background(), StoredConfig{
		Inject:     []*proxy.Flow{sign},
		Check:      []*proxy.Flow{book},
		BeforeSend: func() bool { sent++; return sent <= 1 },
	})
	if sent != 2 || len(found) != 0 {
		t.Fatalf("a budget of 1 request: %d asked, findings %+v", sent, found)
	}
}

func TestStoredXSSNothingToCheck(t *testing.T) {
	srv, _, _ := guestbook(t)
	search := captured(t, srv, "GET /search?q=socks HTTP/1.1\r\nHost: HOST\r\n\r\n")
	if found := StoredXSS(context.Background(), StoredConfig{Inject: []*proxy.Flow{search}}); len(found) != 0 {
		t.Fatalf("no check pages, no findings: %+v", found)
	}
}

// The pages are reloaded with the user's cookies, so one whose URL does
// something must not be.
func TestStoredXSSDoesNotReloadActions(t *testing.T) {
	srv, _, _ := guestbook(t)
	search := captured(t, srv, "GET /search?q=socks HTTP/1.1\r\nHost: HOST\r\n\r\n")
	logout := captured(t, srv, "GET /logout HTTP/1.1\r\nHost: HOST\r\n\r\n")
	remove := captured(t, srv, "GET /posts/3/delete HTTP/1.1\r\nHost: HOST\r\n\r\n")
	book := captured(t, srv, "GET /book HTTP/1.1\r\nHost: HOST\r\n\r\n")
	var reloaded []string
	StoredXSS(context.Background(), StoredConfig{
		Inject: []*proxy.Flow{search}, Check: []*proxy.Flow{logout, remove, book},
		OnProgress: func(p StoredProgress) {
			if p.Phase == "check" {
				reloaded = append(reloaded, p.Current)
			}
		},
	})
	if len(reloaded) != 1 || reloaded[0] != "GET /book" {
		t.Fatalf("reloaded %q, want only the guest book", reloaded)
	}
}
