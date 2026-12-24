package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func TestRepeaterTabsHaveTheRequestAsText(t *testing.T) {
	const raw = "GET /api/products?id=3 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
	const text = "GET /api/products?id=3 HTTP/1.1\nHost: shop.example\n\n"
	a, _ := newTestApp(t, "")
	a.store.Add(&proxy.Flow{ID: 7, Scheme: "http", Host: "shop.example", Request: proxy.Message{Raw: []byte(raw)}})

	fromFlow, err := a.RepeaterFromFlow(7)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := a.RepeaterNewTab("http", "shop.example", text)
	if err != nil {
		t.Fatal(err)
	}
	for _, tab := range []*RepeaterTabView{fromFlow, fresh} {
		b, err := json.Marshal(tab)
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Raw string }
		if err := json.Unmarshal(b, &got); err != nil || got.Raw != text {
			t.Errorf("tab %d: raw = %q (%v), want %q", tab.ID, got.Raw, err, text)
		}
		if saved, _ := a.rep.Get(tab.ID); string(saved.Raw) != raw {
			t.Errorf("tab %d will send %q", tab.ID, saved.Raw)
		}
	}
	if tabs := a.RepeaterTabs(); len(tabs) != 2 || tabs[0].ID != fromFlow.ID || tabs[1].ID != fresh.ID {
		t.Fatalf("tabs = %+v", tabs)
	}
}

// A captured upload is sent again as it was, whatever the UI's text box did to
// it, and an edited body with the right length.
func TestRepeaterSendsTheExactBytes(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%d %q", r.ContentLength, body)
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a, _ := newTestApp(t, "")
	binary := "\x89PNG\r\n\x1a\n\x00\xff" + strings.Repeat("\x80\x01\r\n", 100)
	raw := "POST /up HTTP/1.1\r\nHost: " + host + fmt.Sprintf("\r\nContent-Length: %d\r\n\r\n", len(binary)+3) + "a\r\n" + binary
	a.store.Add(&proxy.Flow{ID: 1, Scheme: "http", Host: host, Request: proxy.Message{Raw: []byte(raw)}})
	tab, err := a.RepeaterFromFlow(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		text string
		fix  bool
		want string
	}{
		{tab.Raw, false, fmt.Sprintf("%d %q", len(binary)+3, "a\r\n"+binary)},
		{strings.Replace(tab.Raw, "\n\na", "\n\nlonger", 1), true, fmt.Sprintf("%d %q", len(binary)+8, "longer\r\n"+binary)},
	} {
		res, err := a.RepeaterSend(tab.ID, "http", host, c.text, c.fix)
		if err != nil {
			t.Fatal(err)
		}
		if _, body, _ := strings.Cut(res.Flow.ResponseRaw, "\n\n"); body != c.want {
			t.Errorf("the server got %.120s\nwant %.120s (%s)", body, c.want, res.Flow.Error)
		}
		if length, _, _ := strings.Cut(c.want, " "); !strings.Contains(res.Raw, "\nContent-Length: "+length+"\n") {
			t.Errorf("the tab shows\n%.200s", res.Raw)
		}
	}
	if tabs := a.RepeaterTabs(); tabs[0].Sent != 2 {
		t.Errorf("%d exchanges, want 2", tabs[0].Sent)
	}
	if f, err := a.RepeaterExchange(tab.ID, 0); err != nil || !strings.Contains(f.RequestRaw, "\n\na␍\n") {
		t.Errorf("the first exchange: %+v, %v", f, err)
	}
	if _, err := a.RepeaterExchange(tab.ID, 2); err == nil {
		t.Error("there is no third exchange")
	}
	if _, err := a.RepeaterSend(tab.ID, "http", host, "POST / HTTP/1.1\n\n[[KANCA_DATA_000000000000: 9 bytes]]", true); err == nil {
		t.Error("a placeholder for nothing was sent")
	}
}
