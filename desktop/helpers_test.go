package main

import (
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/cert"
	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/repeater"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/scanner"
)

// newTestApp returns a complete app that records its events and keeps its
// settings in dir ("" for none).
func newTestApp(t *testing.T, dir string) (*App, *recordedEvents) {
	t.Helper()
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordedEvents{}
	a := &App{
		dir: dir, ca: ca, addr: "127.0.0.1:0", notify: rec.add,
		store: history.New(0), rep: repeater.New(true), rules: rules.NewSet(), scanner: scanner.New(), ws: newWSStore(),
	}
	a.subscribe()
	t.Cleanup(func() { _ = a.StopProxy() })
	return a, rec
}

type recordedEvent struct {
	name string
	data any
}

type recordedEvents struct {
	mu  sync.Mutex
	all []recordedEvent
}

func (r *recordedEvents) add(name string, data any) {
	r.mu.Lock()
	r.all = append(r.all, recordedEvent{name, data})
	r.mu.Unlock()
}

func (r *recordedEvents) named(name string) (out []any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.all {
		if e.name == name {
			out = append(out, e.data)
		}
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain: %s", what)
		}
	}
}

// proxyClient returns a client that goes through the app's running proxy.
func proxyClient(a *App) *http.Client {
	proxyURL := &url.URL{Scheme: "http", Host: a.GetStatus().Addr}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
}
