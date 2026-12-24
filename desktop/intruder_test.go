package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/intruder"
)

func TestIntruderRuns(t *testing.T) {
	release := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "slow") {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		fmt.Fprintf(w, "[%s]", body)
	}))
	defer backend.Close()
	defer close(release)
	host := strings.TrimPrefix(backend.URL, "http://")
	a, events := newTestApp(t, "")
	cfg := func(payloads ...string) IntruderConfig {
		return IntruderConfig{Type: "sniper", Scheme: "http", Host: host, Marker: "§", Threads: 3, Payloads: [][]string{payloads},
			Template: "POST / HTTP/1.1\nHost: " + host + "\nContent-Length: 4\n\nid=§1§"}
	}
	results := func(run int64) (out []intruder.Result) {
		for _, e := range events.named("intruder:results") {
			if r := e.(IntruderResults); r.Run == run {
				out = append(out, r.Results...)
			}
		}
		return out
	}
	done := func(run int64) *IntruderDone {
		for _, e := range events.named("intruder:done") {
			if d := e.(IntruderDone); d.Run == run {
				return &d
			}
		}
		return nil
	}

	var many []string
	for i := range 60 {
		many = append(many, fmt.Sprintf("value%d", i))
	}
	if err := a.StartIntruder(1, cfg(many...)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the attack ends", func() bool { return done(1) != nil })
	res := results(1)
	if len(res) != 60 || done(1).Sent != 60 || done(1).Stopped {
		t.Fatalf("%d results, done %+v", len(res), done(1))
	}
	if n := len(events.named("intruder:results")); n > 30 {
		t.Errorf("%d events for 60 results", n)
	}
	for _, r := range res[:3] {
		f, err := a.IntruderExchange(1, r.Index)
		if err != nil || !strings.HasSuffix(f.ResponseRaw, "[id="+r.Payloads[0]+"]") || !strings.Contains(f.RequestRaw, r.Payloads[0]) {
			t.Errorf("exchange %d = %+v, %v", r.Index, f, err)
		}
	}
	if _, err := a.IntruderExchange(1, 60); err == nil {
		t.Error("there is no result 60")
	}

	// Stop has to work for a second attack too, and one attack must not end
	// or report for another.
	if err := a.StartIntruder(2, cfg("slow")); err != nil {
		t.Fatal(err)
	}
	if err := a.StartIntruder(3, cfg("slow", "slow2")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second attack is replaced", func() bool { return done(2) != nil && done(2).Stopped })
	if done(3) != nil {
		t.Fatal("the third attack ended with the second")
	}
	a.StopIntruder()
	eventually(t, "the third attack stops", func() bool { return done(3) != nil && done(3).Stopped })
	if _, err := a.IntruderExchange(1, 0); err == nil {
		t.Error("only the latest attack's traffic is kept")
	}
}
