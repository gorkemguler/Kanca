package project

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/scanner"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	reqH := http.Header{"User-Agent": {"kanca"}}
	respH := http.Header{"Content-Type": {"text/html"}}
	orig := &proxy.Flow{
		ID: 7, Scheme: "https", Method: "GET", Host: "example.com:443",
		Path: "/a", URL: "https://example.com:443/a", StatusCode: 200,
		Duration: 12, Started: time.Unix(1700000000, 0).UTC(),
		Request:  proxy.Message{Raw: []byte("GET /a HTTP/1.1\r\n\r\n"), Headers: reqH, Body: []byte("q=1")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nhi"), Headers: respH, Body: []byte("hi")},
	}

	f := File{
		Version: "1.0",
		Flows:   []FlowDTO{FromFlow(orig)},
		Rules:   []rules.Rule{{Name: "r", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Match: "a", Replace: "b"}},
		Findings: []scanner.Finding{
			{ID: 1, Severity: scanner.Medium, Title: "Missing HSTS", Host: "example.com:443"},
		},
		ScopeOn:    true,
		ScopeHosts: []string{"example.com"},
		Repeater:   []RepeaterTab{{Name: "Tab 1", Scheme: "https", Host: "example.com", Raw: []byte("GET / HTTP/1.1\r\n\r\n\x00\xff")}},
		WebSockets: []WebSocket{{ID: 7, Host: "example.com", URL: "wss://example.com/ws", OpenedAt: time.Unix(1700000000, 0).UTC(),
			Frames: []WebSocketFrame{{Direction: "client->server", Opcode: "binary", Final: true, Payload: []byte{0, 0xff}}}}},
	}

	path := filepath.Join(t.TempDir(), "session.kanca.json")
	if err := Save(path, f); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	if loaded.SavedAt.IsZero() {
		t.Error("SavedAt not stamped")
	}
	if len(loaded.Rules) != 1 || loaded.Rules[0].Name != "r" {
		t.Fatalf("rules lost: %+v", loaded.Rules)
	}
	if len(loaded.Findings) != 1 || loaded.Findings[0].Title != "Missing HSTS" {
		t.Fatalf("findings lost: %+v", loaded.Findings)
	}
	if !loaded.ScopeOn || len(loaded.ScopeHosts) != 1 {
		t.Fatalf("scope lost: %+v", loaded)
	}

	if !reflect.DeepEqual(loaded.Repeater, f.Repeater) || !reflect.DeepEqual(loaded.WebSockets, f.WebSockets) {
		t.Fatalf("repeater tabs or WebSockets lost: %+v %+v", loaded.Repeater, loaded.WebSockets)
	}

	flows := loaded.FlowList()
	if len(flows) != 1 {
		t.Fatalf("flow count = %d", len(flows))
	}
	got := flows[0]
	if got.ID != 7 || got.URL != orig.URL || got.StatusCode != 200 {
		t.Fatalf("flow meta lost: %+v", got)
	}
	if string(got.Request.Raw) != string(orig.Request.Raw) {
		t.Fatalf("request raw lost: %q", got.Request.Raw)
	}
	if string(got.Response.Body) != "hi" {
		t.Fatalf("response body lost: %q", got.Response.Body)
	}
	if got.Request.Headers.Get("User-Agent") != "kanca" {
		t.Fatalf("request headers lost: %v", got.Request.Headers)
	}
}

func TestLoadRejectsUnknownVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "weird.kanca.json")
	if err := Save(path, File{Flows: []FlowDTO{}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Rewrite with a foreign version marker.
	rewritten := strings.Replace(string(data), `"version": "1"`, `"version": "v99-foreign"`, 1)
	if rewritten == string(data) {
		t.Fatal("version stamp not found in saved file")
	}
	if err := os.WriteFile(path, []byte(rewritten), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted a foreign version, want an error")
	}
	// A newer major ("2") must also fail, while the 0.x/1.x lineage loads.
	for _, v := range []string{"2", "10.0"} {
		rewritten2 := strings.Replace(string(data), `"version": "1"`, `"version": "`+v+`"`, 1)
		if err := os.WriteFile(path, []byte(rewritten2), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("Load accepted newer-major version %q, want an error", v)
		}
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garbage.kanca.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted garbage, want an error")
	}
}

func TestBodiesAreDedupedAgainstRaw(t *testing.T) {
	orig := &proxy.Flow{
		Method: "POST", Request: proxy.Message{
			Raw:  []byte("POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nq=1"),
			Body: []byte("q=1"),
		},
		Response: proxy.Message{
			Raw:  []byte("HTTP/1.1 200 OK\r\n\r\nhi"),
			Body: []byte("hi"),
		},
	}
	dto := FromFlow(orig)
	if dto.ReqBody != nil || dto.RespBody != nil {
		t.Fatalf("bodies not deduped: req=%q resp=%q", dto.ReqBody, dto.RespBody)
	}
	path := filepath.Join(t.TempDir(), "dedup.kanca.json")
	if err := Save(path, File{Flows: []FlowDTO{dto}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(data), `"reqBody"`) || strings.Contains(string(data), `"respBody"`) {
		t.Fatal("deduped bodies were written to disk")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := loaded.FlowList()[0]
	if string(got.Request.Body) != "q=1" || string(got.Response.Body) != "hi" {
		t.Fatalf("bodies lost: req=%q resp=%q", got.Request.Body, got.Response.Body)
	}
}

func TestTruncatedFlagsRoundTrip(t *testing.T) {
	orig := &proxy.Flow{
		Request:  proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n"), Truncated: true},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nabc"), Truncated: true},
	}
	path := filepath.Join(t.TempDir(), "trunc.kanca.json")
	if err := Save(path, File{Flows: []FlowDTO{FromFlow(orig)}}); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := loaded.FlowList()[0]
	if !got.Request.Truncated || !got.Response.Truncated {
		t.Fatalf("truncated flags lost: req=%v resp=%v", got.Request.Truncated, got.Response.Truncated)
	}
}

func TestSaveRejectsOversizedProject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.kanca.json")
	f := File{Flows: []FlowDTO{{ReqRaw: make([]byte, 1024)}}}
	err := saveTo(path, f, 512)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Save accepted an oversized project: %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("Save left a file behind on rejection: %v", statErr)
	}
}

func TestLoadRejectsOversizedFileBeforeReading(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.kanca.json")
	fh, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := fh.Truncate(maxProjectBytes + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if err := fh.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Load accepted an oversized file: %v", err)
	}
}

func TestSaveReplacesAtomicallyAndLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.kanca.json")
	for i := 0; i < 2; i++ {
		if err := Save(path, File{Flows: []FlowDTO{{ID: int64(i)}}}); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "session.kanca.json" {
		t.Fatalf("unexpected files after save: %v", entries)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded.Flows) != 1 || loaded.Flows[0].ID != 1 {
		t.Fatalf("last save did not win: %+v", loaded.Flows)
	}
}

// Files of version 0.3.x have the flows in the middle, and none may be null.
func TestLoadOlderFiles(t *testing.T) {
	for _, c := range []struct {
		data  string
		flows int
	}{
		{`{"version": "0.3.3", "savedAt": "2026-10-20T10:00:00Z", "flows": [{"id": 1, "reqRaw": "R0VU"}, {"id": 2}],
			"rules": null, "findings": [{"id": 4, "title": "x"}], "scopeEnabled": true, "scopeHosts": ["a.test"]}`, 2},
		{`{"version": "1", "flows": null, "findings": [{"id": 4}], "scopeEnabled": true, "scopeHosts": ["a.test"]}`, 0},
		{`{"flows": [], "findings": [{"id": 4}], "scopeEnabled": true, "scopeHosts": ["a.test"], "from the future": {"a": [1]}}`, 0},
	} {
		path := filepath.Join(t.TempDir(), "old.kanca.json")
		if err := os.WriteFile(path, []byte(c.data), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := Load(path)
		if err != nil {
			t.Fatalf("%s: %v", c.data, err)
		}
		if len(f.Flows) != c.flows || len(f.Findings) != 1 || f.Findings[0].ID != 4 || !f.ScopeOn || len(f.ScopeHosts) != 1 {
			t.Errorf("%s: got %+v", c.data, f)
		}
	}
	for _, data := range []string{``, `[]`, `{"flows": {}}`, `{"flows": [{"id": 1}`, `{"flows": [1]}`, `{"flows": []`} {
		path := filepath.Join(t.TempDir(), "broken.kanca.json")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%q was accepted", data)
		}
	}
}
