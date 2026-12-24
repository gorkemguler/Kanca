package proxy

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// decide answers every held item with fn, on the goroutine that holds it.
func decide(p *Proxy, fn func(*Held) (Decision, []byte)) {
	p.Interceptor().SetEnabled(true)
	p.OnHold(func(h *Held) {
		d, raw := fn(h)
		p.Interceptor().Resolve(h.ID, d, raw)
	})
}

func body(t *testing.T, resp *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Editing the Host header of an intercepted request tests how the server
// handles it; it doesn't send the request, cookies included, somewhere else.
func TestEditedHostHeaderStaysWithTheServer(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "host "+r.Host) }, func(t *testing.T, base string) {
		r := newRig(t, func(p *Proxy) {
			decide(p, func(h *Held) (Decision, []byte) {
				i := strings.Index(string(h.Raw), "Host: ")
				j := i + strings.Index(string(h.Raw[i:]), "\r\n")
				return DecisionForward, []byte(string(h.Raw[:i]) + "Host: evil.example" + string(h.Raw[j:]))
			})
		})
		resp, err := r.client.Get(base)
		if got := body(t, resp, err); got != "host evil.example" {
			t.Fatalf("got %q", got)
		}
	})
}

func TestEditedBodyIsSentWhateverItsLength(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body) // all of it first: net/http drops what is unread when the response starts
		if err != nil {
			t.Error(err)
		}
		_, _ = w.Write(b)
	}, func(t *testing.T, base string) {
		for _, edited := range []string{"x", "", strings.Repeat("longer", 1000)} {
			r := newRig(t, func(p *Proxy) {
				decide(p, func(h *Held) (Decision, []byte) {
					return DecisionForward, []byte(strings.Replace(string(h.Raw), "original", edited, 1))
				})
			})
			resp, err := r.client.Post(base, "text/plain", strings.NewReader("original"))
			if got := body(t, resp, err); got != edited {
				t.Fatalf("edited the body to %.20q (%d bytes), the server got %.20q (%d bytes)", edited, len(edited), got, len(got))
			}
			f := r.waitFlow(t, "recorded", func(*Flow) bool { return true })
			if f.Request.BodyString() != edited || edited != "" && !strings.Contains(string(f.Request.Raw), fmt.Sprintf("Content-Length: %d\r\n", len(edited))) {
				t.Fatalf("history shows\n%.200s", f.Request.Raw)
			}
		}
	})
}

func TestEditThatCannotBeSentIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the original request was sent instead of the edited one")
	}))
	defer srv.Close()
	r := newRig(t, func(p *Proxy) {
		decide(p, func(*Held) (Decision, []byte) { return DecisionForward, []byte("not a request") })
	})
	resp, err := r.client.Get(srv.URL)
	if got := body(t, resp, err); resp.StatusCode != http.StatusBadGateway || !strings.Contains(got, "can't send the edited request") {
		t.Fatalf("%d %q", resp.StatusCode, got)
	}
	r.waitFlow(t, "marked as failed", func(f *Flow) bool { return strings.Contains(f.Error, "edited request") })
}

// A dropped request gets an answer and shows in the history. Browsers retry
// when the connection just closes, which would queue it again.
func TestDroppedRequestIsAnsweredAndRecorded(t *testing.T) {
	servers(t, func(http.ResponseWriter, *http.Request) { t.Error("a dropped request was sent") }, func(t *testing.T, base string) {
		held := 0
		r := newRig(t, func(p *Proxy) {
			decide(p, func(*Held) (Decision, []byte) { held++; return DecisionDrop, nil })
		})
		resp, err := r.client.Get(base)
		if got := body(t, resp, err); resp.StatusCode != http.StatusForbidden || !strings.Contains(got, "dropped") {
			t.Fatalf("%d %q", resp.StatusCode, got)
		}
		f := r.waitFlow(t, "the dropped request", func(*Flow) bool { return true })
		if f.Error != "request dropped in Intercept" || held != 1 {
			t.Fatalf("recorded with error %q after %d hold(s)", f.Error, held)
		}
	})
}

func TestDroppedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secret") }))
	defer srv.Close()
	r := newRig(t, func(p *Proxy) {
		p.Interceptor().SetInterceptResponses(true)
		decide(p, func(h *Held) (Decision, []byte) {
			if h.Direction == DirectionResponse {
				return DecisionDrop, nil
			}
			return DecisionForward, nil
		})
	})
	resp, err := r.client.Get(srv.URL)
	if got := body(t, resp, err); resp.StatusCode != http.StatusForbidden || strings.Contains(got, "secret") {
		t.Fatalf("%d %q", resp.StatusCode, got)
	}
}

// Compressed responses are held as text and can be edited as text.
func TestHeldResponseIsReadable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, strings.Repeat("price: 100\n", 100))
		zw.Close()
	}))
	defer srv.Close()
	r := newRig(t, func(p *Proxy) {
		p.Interceptor().SetInterceptResponses(true)
		decide(p, func(h *Held) (Decision, []byte) {
			if h.Direction == DirectionRequest {
				return DecisionForward, nil
			}
			return DecisionForward, []byte(strings.Replace(string(h.Raw), "price: 100", "price: 1", 1))
		})
	})
	resp, err := r.client.Get(srv.URL)
	want := "price: 1\n" + strings.Repeat("price: 100\n", 99)
	if got := body(t, resp, err); got != want {
		t.Fatalf("got %.60q", got)
	}
	if f := r.waitFlow(t, "recorded", func(*Flow) bool { return true }); f.Response.BodyString() != want {
		t.Fatalf("history shows %.60q, not what the browser got", f.Response.BodyString())
	}
}

func TestOnlyFilteredHostsAreHeld(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()
	r := newRig(t, func(p *Proxy) {
		p.Interceptor().SetFilter(func(host string) bool { return host == "target.example" })
		p.Interceptor().SetEnabled(true) // nobody decides: a held request would hang
	})
	r.client.Timeout = 3 * time.Second
	resp, err := r.client.Get(srv.URL)
	if got := body(t, resp, err); got != "ok" {
		t.Fatal(got)
	}
}

// A held request leaves the queue when the page that sent it is gone.
func TestHeldRequestLeavesWithItsClient(t *testing.T) {
	servers(t, func(http.ResponseWriter, *http.Request) { t.Error("a held request was sent after its client had left") }, func(t *testing.T, base string) {
		held, released := make(chan int64, 1), make(chan int64, 1)
		r := newRig(t, func(p *Proxy) {
			p.Interceptor().SetEnabled(true)
			p.OnHold(func(h *Held) { held <- h.ID })
			p.OnRelease(func(id int64) { released <- id })
		})
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
		go func() { _, _ = r.client.Do(req) }()
		id := <-held
		if n := len(r.Interceptor().Pending()); n != 1 {
			t.Fatalf("%d items in the queue, want 1", n)
		}
		cancel()
		select {
		case got := <-released:
			if got != id {
				t.Fatalf("released #%d, want #%d", got, id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the request stayed in the queue")
		}
		if n := len(r.Interceptor().Pending()); n != 0 {
			t.Fatalf("%d items left in the queue", n)
		}
		r.waitFlow(t, "the abandoned request", func(f *Flow) bool { return strings.Contains(f.Error, "while the request was held") })
	})
}

func TestPendingIsInOrderOfArrival(t *testing.T) {
	ic := newInterceptor()
	ic.SetEnabled(true)
	for _, id := range []int64{5, 3, 9, 1} {
		done := make(chan struct{})
		ic.setOnHold(func(*Held) { close(done) })
		go ic.hold(context.Background(), id, DirectionRequest, "a", "GET", "http://a/", nil)
		<-done
	}
	var ids []int64
	for _, h := range ic.Pending() {
		ids = append(ids, h.ID)
	}
	if fmt.Sprint(ids) != "[5 3 9 1]" {
		t.Fatalf("queue order %v", ids)
	}
	ic.ForwardAll()
}

// Changing what is intercepted lets go of what no longer is, and only that.
func TestRecheckForwardsWhatIsNoLongerHeld(t *testing.T) {
	ic := newInterceptor()
	ic.SetEnabled(true)
	ic.SetInterceptResponses(true)
	done := make(chan int64, 3)
	for id, h := range map[int64]struct {
		dir  Direction
		host string
	}{1: {DirectionRequest, "target.test:443"}, 2: {DirectionRequest, "ads.test:443"}, 3: {DirectionResponse, "target.test:443"}} {
		go func() {
			ic.hold(context.Background(), id, h.dir, h.host, "GET", "", nil)
			done <- id
		}()
	}
	waitHeld := func(want ...int64) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			var ids []int64
			for _, h := range ic.Pending() {
				ids = append(ids, h.ID)
			}
			slices.Sort(ids)
			if slices.Equal(ids, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("held: %v, want %v", ids, want)
			}
		}
	}
	waitHeld(1, 2, 3)
	ic.SetFilter(func(host string) bool { return host == "target.test" })
	ic.Recheck()
	waitHeld(1, 3)
	ic.SetInterceptResponses(false)
	ic.Recheck()
	waitHeld(1)
	ic.SetEnabled(false)
	ic.Recheck()
	waitHeld()
	for range 3 {
		<-done
	}
}
