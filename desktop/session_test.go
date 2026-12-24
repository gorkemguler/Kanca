package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/scanner"
)

func page(id int64, path string) *proxy.Flow {
	h := http.Header{"Content-Type": {"text/html"}}
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi</p>")
	return &proxy.Flow{ID: id, Method: "GET", Scheme: "https", Host: "shop.test:443", Path: path, URL: "https://shop.test:443" + path, StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET " + path + " HTTP/1.1\r\nHost: shop.test\r\n\r\n"), Headers: http.Header{}},
		Response: proxy.Message{Raw: raw, Headers: h, Body: raw[len(raw)-9:]}}
}

func TestProjectsKeepEverything(t *testing.T) {
	a, _ := newTestApp(t, "")
	a.store.Add(page(501, "/a"))
	a.store.Add(page(502, "/b"))
	a.scanner.Wait()
	passive := len(a.scanner.Findings())
	a.scanner.Add(scanner.Finding{Severity: scanner.High, Title: "SQL injection in id", Host: "shop.test:443", URL: "https://shop.test/b", FlowID: 502})
	all := a.scanner.Findings()
	if err := a.SetFindingStatus([]int64{all[len(all)-1].ID}, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if err := a.AnnotateFlow(502, "look here", "red"); err != nil {
		t.Fatal(err)
	}
	tab, _ := a.RepeaterNewTab("https", "shop.test", "GET /tab HTTP/1.1\nHost: shop.test\n\n")
	a.ws.onOpen(501, "shop.test:443", "wss://shop.test/ws")
	a.ws.onFrame(501, "shop.test:443", "wss://shop.test/ws", text("client->server", "hello"))
	a.SetScope(ScopeConfig{Hosts: []string{"shop.test"}})
	if err := a.SetRules([]rules.Rule{{Name: "r", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Replace: "X: 1"}}); err != nil {
		t.Fatal(err)
	}
	if n := a.GetSession(); n.Unsaved != 2 || n.Requests != 2 {
		t.Fatalf("session = %+v", n)
	}
	path := filepath.Join(t.TempDir(), "p.json")
	if err := a.saveProjectTo(path); err != nil {
		t.Fatal(err)
	}
	if n := a.GetSession(); n.Unsaved != 0 {
		t.Fatalf("after saving: %+v", n)
	}

	// Into an app that has used some of the IDs, and has a session of its own.
	b, events := newTestApp(t, "")
	b.store.Add(page(proxy.ReserveFlowIDs(1, 600)+1, "/old"))
	b.RepeaterNewTab("http", "old.test", "GET / HTTP/1.1\n\n")
	if err := b.loadProjectFrom(path); err != nil {
		t.Fatal(err)
	}
	b.scanner.Wait()
	entries := b.ListHistory(HistoryFilter{}).Entries
	if len(entries) != 2 || entries[0].Path != "/b" || entries[0].Comment != "look here" || entries[0].ID == 502 || entries[0].ID != entries[1].ID+1 {
		t.Fatalf("history = %+v", entries)
	}
	findings := b.scanner.Findings()
	if len(findings) != passive+1 {
		t.Fatalf("%d findings, want %d", len(findings), passive+1)
	}
	if f := findings[len(findings)-1]; f.Status != scanner.StatusConfirmed || f.FlowID != entries[0].ID || f.Title != "SQL injection in id" {
		t.Fatalf("the scan's finding = %+v", f)
	}
	if tabs := b.RepeaterTabs(); len(tabs) != 1 || tabs[0].Raw != tab.Raw || tabs[0].Host != "shop.test" {
		t.Fatalf("tabs = %+v", tabs)
	}
	if ws := b.GetWSSessions(); len(ws) != 1 || ws[0].ID != entries[1].ID || ws[0].Frames != 1 {
		t.Fatalf("WebSockets = %+v", ws)
	}
	if sc := b.GetScope(); !slices.Equal(sc.Hosts, []string{"shop.test"}) || len(b.GetRules()) != 1 {
		t.Fatalf("scope %+v, rules %+v", sc, b.GetRules())
	}
	if len(events.named("project:loaded")) != 1 || len(events.named("history:reset")) != 1 {
		t.Fatal("the UI wasn't told")
	}
	if b.GetSession().Unsaved != 0 {
		t.Error("what was just opened isn't unsaved")
	}

	// A file that can't be used changes nothing.
	for _, broken := range []string{"{", `{"version":"1","flows":[],"rules":[{"name":"x","match":"(","enabled":true,"phase":"request","part":"body"}]}`} {
		p := filepath.Join(t.TempDir(), "broken.json")
		_ = os.WriteFile(p, []byte(broken), 0o600)
		if err := b.loadProjectFrom(p); err == nil {
			t.Fatalf("%s was opened", broken)
		}
		if len(b.ListHistory(HistoryFilter{}).Entries) != 2 || len(b.GetRules()) != 1 || len(b.RepeaterTabs()) != 1 {
			t.Fatalf("%s changed the session", broken)
		}
	}
}

func TestRenumber(t *testing.T) {
	ids := func(in ...int64) string {
		var flows []*proxy.Flow
		for _, id := range in {
			flows = append(flows, &proxy.Flow{ID: id})
		}
		renumber(flows)
		base := flows[0].ID
		var out []int64
		for _, f := range flows {
			if f.ID < 1 {
				t.Errorf("%v: #%d", in, f.ID)
			}
			out = append(out, f.ID-base)
		}
		return fmt.Sprint(out)
	}
	for want, in := range map[string][]int64{
		"[0 3 -1]":  {10, 13, 9},    // gaps and order stay
		"[0 1 2]":   {4, 4, 5},      // twice the same
		"[0 1 2 3]": {0, 7, 8, 100}, // not a valid ID
		"[0 1]":     {1, 1 << 60},
	} {
		if got := ids(in...); got != want {
			t.Errorf("%v became %s, want %s", in, got, want)
		}
	}
	// Whatever was read, the next request gets an ID of its own.
	a := []*proxy.Flow{{ID: 1}, {ID: 2}}
	b := []*proxy.Flow{{ID: 1}, {ID: 2}}
	renumber(a)
	renumber(b)
	if b[0].ID <= a[1].ID {
		t.Fatalf("clash: %d, %d and %d, %d", a[0].ID, a[1].ID, b[0].ID, b[1].ID)
	}
}

func TestHARIsAddedToTheHistory(t *testing.T) {
	a, _ := newTestApp(t, "")
	a.store.Add(page(proxy.ReserveFlowIDs(1, 1)+1, "/captured"))
	har := `{"log":{"version":"1.2","entries":[
		{"startedDateTime":"2026-12-01T10:00:00Z","time":5,"request":{"method":"GET","url":"https://x.test/one","headers":[]},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}],"content":{"text":"hi"}}},
		{"startedDateTime":"2026-12-01T10:00:01Z","time":5,"request":{"method":"GET","url":"https://x.test/two","headers":[]},"response":{"status":404,"headers":[],"content":{}}}]}}`
	path := filepath.Join(t.TempDir(), "x.har")
	if err := os.WriteFile(path, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if n, err := a.importHARFrom(path); err != nil || n != 2 {
			t.Fatalf("imported %d, %v", n, err)
		}
	}
	var paths []string
	for _, e := range a.ListHistory(HistoryFilter{}).Entries {
		paths = append(paths, e.Path)
	}
	if got := strings.Join(paths, " "); got != "/two /one /two /one /captured" {
		t.Fatalf("history: %s", got)
	}
	a.scanner.Wait()
	if len(a.scanner.Findings()) == 0 {
		t.Error("the imported traffic wasn't inspected")
	}
}

// The UI hears about traffic in batches of IDs.
func TestHistoryEvents(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.URL.Path) }))
	defer backend.Close()
	a, events := newTestApp(t, "")
	if _, err := a.StartProxy(""); err != nil {
		t.Fatal(err)
	}
	client := proxyClient(a)
	const n = 40
	for i := range n {
		resp, err := client.Get(fmt.Sprintf("%s/%d", backend.URL, i))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	changed := func() map[int64]bool {
		ids := map[int64]bool{}
		for _, e := range events.named("history:changed") {
			for _, id := range e.(HistoryChange).Changed {
				ids[id] = true
			}
		}
		return ids
	}
	eventually(t, "every request is reported", func() bool { return len(changed()) == n })
	if got := a.GetSession(); got.Unsaved != n {
		t.Errorf("session = %+v, want %d unsaved", got, n)
	}
	a.ClearHistory()
	if got := a.GetSession(); got != (SessionInfo{}) {
		t.Errorf("after clearing: %+v", got)
	}
}

func TestQuittingAsksOnlyAboutUnsavedTraffic(t *testing.T) {
	a, _ := newTestApp(t, "")
	if a.beforeClose(nil) {
		t.Fatal("with nothing to lose, nothing should keep the app open")
	}
	a.unsaved.Store(3)
	a.askingToQuit.Store(true) // the question is on the screen
	if !a.beforeClose(nil) {
		t.Fatal("quit without waiting for the answer")
	}
	a.quitting.Store(true)
	if a.beforeClose(nil) {
		t.Fatal("asked again after the user agreed")
	}
}

func TestSignalsEndKanca(t *testing.T) {
	a, _ := newTestApp(t, "")
	a.unsaved.Store(3)
	for _, tt := range []struct {
		name string
		sent []os.Signal
		ends bool
	}{
		{"Ctrl+C leaves it to the window", []os.Signal{os.Interrupt}, false},
		{"Ctrl+C twice", []os.Signal{os.Interrupt, os.Interrupt}, true},
		{"SIGTERM", []os.Signal{syscall.SIGTERM}, true},
	} {
		signals := make(chan os.Signal, len(tt.sent))
		for _, s := range tt.sent {
			signals <- s
		}
		close(signals)
		ended := false
		a.followSignals(signals, func() { ended = true })
		if ended != tt.ends {
			t.Errorf("%s: ended = %v, want %v", tt.name, ended, tt.ends)
		}
	}
}
