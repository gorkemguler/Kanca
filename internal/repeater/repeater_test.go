package repeater

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func TestRepeaterSend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "method=%s ua=%s", r.Method, r.Header.Get("User-Agent"))
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)

	r := New(true)
	raw := []byte("GET / HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: kanca-repeater\r\n\r\n")
	tab := r.NewTab("probe", "http", u.Host, raw)

	f, ok := r.Send(context.Background(), tab.ID)
	if !ok {
		t.Fatal("send returned not-ok")
	}
	if f.Error != "" {
		t.Fatalf("send error: %s", f.Error)
	}
	if f.StatusCode != 200 {
		t.Fatalf("status = %d", f.StatusCode)
	}
	if got := f.Response.BodyString(); got != "method=GET ua=kanca-repeater" {
		t.Fatalf("body = %q", got)
	}

	// History should now hold one flow for this tab.
	tabs := r.Tabs()
	if len(tabs) != 1 || len(tabs[0].History) != 1 {
		t.Fatalf("history not recorded: %+v", tabs)
	}
}

func TestRepeaterUpdateAndResend(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)

	r := New(true)
	tab := r.NewTab("", "http", u.Host, []byte("GET /one HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"))
	f1, _ := r.Send(context.Background(), tab.ID)
	if f1.Response.BodyString() != "/one" {
		t.Fatalf("f1 body = %q", f1.Response.BodyString())
	}

	r.Update(tab.ID, "http", u.Host, []byte("GET /two HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"))
	f2, _ := r.Send(context.Background(), tab.ID)
	if f2.Response.BodyString() != "/two" {
		t.Fatalf("f2 body = %q", f2.Response.BodyString())
	}
}

func TestCancelEndsARequestThatHangs(t *testing.T) {
	arrived := make(chan struct{}, 2)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	r := New(true)
	tab := r.NewTab("", "http", u.Host, []byte("GET / HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"))
	for name, stop := range map[string]func(int64){"cancel": r.Cancel, "close": r.Close} {
		done := make(chan string, 1)
		go func() {
			f, _ := r.Send(context.Background(), tab.ID)
			done <- f.Error
		}()
		if name == "close" {
			time.Sleep(20 * time.Millisecond)
		}
		<-arrived
		stop(tab.ID)
		select {
		case msg := <-done:
			if msg == "" {
				t.Errorf("%s: the request should have failed", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still waiting", name)
		}
		if name == "close" {
			tab = r.NewTab("", tab.Scheme, tab.Host, tab.Raw)
		}
	}
}

func TestRestoreReplacesTabsInOrder(t *testing.T) {
	r := New(true)
	r.NewTab("", "http", "old.test", nil)
	saved := []Tab{{Name: "login", Scheme: "https", Host: "a.test", Raw: []byte("GET /a HTTP/1.1\r\n\r\n")}, {Name: "", Host: "b.test"}, {Name: "c"}}
	r.Restore(saved)
	tabs := r.Tabs()
	if len(tabs) != 3 || tabs[0].Name != "login" || string(tabs[0].Raw) != string(saved[0].Raw) || tabs[1].Host != "b.test" || tabs[2].Name != "c" {
		t.Fatalf("tabs = %+v", tabs)
	}
	if got, ok := r.Get(tabs[1].ID); !ok || got.Name == "" || got.Host != "b.test" {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	if _, ok := r.Get(1); ok {
		t.Fatal("the old tab is still there")
	}
}

func TestHistoryIsBounded(t *testing.T) {
	var tab Tab
	for i := range maxHistory + 20 {
		tab.record(&proxy.Flow{ID: int64(i)})
	}
	if len(tab.History) != maxHistory || tab.History[maxHistory-1].ID != maxHistory+19 {
		t.Fatalf("%d exchanges kept, the last is #%d", len(tab.History), tab.History[len(tab.History)-1].ID)
	}
	large := &proxy.Flow{ID: 1000, Response: proxy.Message{Raw: make([]byte, maxHistoryBytes)}}
	tab.record(large)
	tab.record(&proxy.Flow{ID: 1001, Request: proxy.Message{Raw: []byte("GET")}})
	if len(tab.History) != 1 || tab.History[0].ID != 1001 {
		t.Fatalf("%d exchanges kept though one is too large", len(tab.History))
	}
	tab.record(large)
	if len(tab.History) != 1 || tab.History[0] != large {
		t.Fatal("the latest exchange has to stay, whatever its size")
	}
}
