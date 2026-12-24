package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInterceptOutlastsTheProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", r.URL.Path, body)
	}))
	defer backend.Close()
	a, events := newTestApp(t, "")

	// Set before the proxy runs, it applies from the first request on.
	if st := a.SetIntercept(InterceptOptions{Enabled: true}); !st.Enabled || len(st.Held) != 0 {
		t.Fatalf("state = %+v", st)
	}
	send := func(path string) <-chan string {
		got := make(chan string, 1)
		client := proxyClient(a)
		go func() {
			resp, err := client.Post(backend.URL+path, "text/plain", strings.NewReader("body"))
			if err != nil {
				got <- err.Error()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			got <- fmt.Sprintf("%d %s", resp.StatusCode, b)
		}()
		return got
	}
	held := func(n int) []HeldItem {
		t.Helper()
		eventually(t, fmt.Sprintf("%d messages held", n), func() bool { return len(a.GetIntercept().Held) == n })
		return a.GetIntercept().Held
	}

	for round := range 2 { // and again after a restart
		if _, err := a.StartProxy(""); err != nil {
			t.Fatal(err)
		}
		reply := send("/one")
		h := held(1)[0]
		if h.Method != "POST" || h.Direction != "request" || h.Length == 0 {
			t.Fatalf("held %+v", h)
		}
		view, err := a.GetHeld(h.ID)
		if err != nil || !strings.HasSuffix(view.Raw, "\n\nbody") {
			t.Fatalf("held message %+v, %v", view, err)
		}
		if err := a.ForwardHeld(h.ID, strings.Replace(view.Raw, "\n\nbody", "\n\nedited and longer", 1)); err != nil {
			t.Fatal(err)
		}
		if got := <-reply; got != "200 /one edited and longer" {
			t.Fatalf("round %d: %s", round, got)
		}
		if err := a.ForwardHeld(h.ID, view.Raw); err == nil {
			t.Error("a message can't be forwarded twice")
		}
		if round == 0 {
			// Stopping lets go of what is held.
			waiting := send("/two")
			held(1)
			if err := a.StopProxy(); err != nil {
				t.Fatal(err)
			}
			<-waiting
			held(0)
		}
	}
	if len(events.named("intercept:changed")) == 0 {
		t.Error("the UI wasn't told")
	}

	dropped := send("/three")
	a.DropHeld(held(1)[0].ID)
	if got := <-dropped; strings.HasPrefix(got, "200") {
		t.Errorf("dropped, but the client got %s", got)
	}

	// Only targets: this server isn't one, then it is.
	waiting := send("/four")
	held(1)
	a.SetScope(ScopeConfig{Hosts: []string{"other.test"}})
	a.SetIntercept(InterceptOptions{Enabled: true, OnlyTargets: true})
	if got := <-waiting; got != "200 /four body" {
		t.Errorf("no longer held: %s", got)
	}
	if got := <-send("/five"); got != "200 /five body" {
		t.Errorf("not a target: %s", got)
	}
	a.AddTarget("127.0.0.1")
	waiting = send("/six")
	held(1)
	a.SetIntercept(InterceptOptions{Responses: true}) // responses alone aren't held while it is off
	if got := <-waiting; got != "200 /six body" {
		t.Errorf("turned off: %s", got)
	}
}
