package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/cert"
)

// rig is a running proxy with a browser-like client and a log of its flows.
type rig struct {
	*Proxy
	client *http.Client
	mu     sync.Mutex
	seen   []*Flow
	bell   chan struct{}
}

func newRig(t *testing.T, setup ...func(*Proxy)) *rig {
	t.Helper()
	p := startTestProxy(t)
	r := &rig{Proxy: p, bell: make(chan struct{}, 1000)}
	p.OnFlow(func(f *Flow) {
		r.mu.Lock()
		r.seen = append(r.seen, f)
		r.mu.Unlock()
		r.bell <- struct{}{}
	})
	for _, fn := range setup {
		fn(p)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	r.client = browser(p)
	t.Cleanup(r.client.CloseIdleConnections)
	return r
}

// browser returns a client that uses p as its proxy, trusts its certificate
// and, like a browser, doesn't add anything of its own.
func browser(p *Proxy) *http.Client {
	proxyURL, _ := url.Parse("http://" + p.Addr())
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.ca.RootCertPEM())
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableCompression: true,
	}}
}

func (r *rig) flows() []*Flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*Flow(nil), r.seen...)
}

// waitFlow returns the first recorded flow that ok accepts.
func (r *rig) waitFlow(t *testing.T, what string, ok func(*Flow) bool) *Flow {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		for _, f := range r.flows() {
			if ok(f) {
				return f
			}
		}
		select {
		case <-r.bell:
		case <-timeout:
			t.Fatalf("no flow recorded that is %s; got %d flow(s)", what, len(r.flows()))
		}
	}
}

// servers runs fn against a plain-HTTP and an HTTPS server with the handler:
// the first is proxied request by request, the second through a tunnel.
func servers(t *testing.T, h http.HandlerFunc, fn func(t *testing.T, base string)) {
	t.Helper()
	for name, start := range map[string]func(http.Handler) *httptest.Server{"http": httptest.NewServer, "https": httptest.NewTLSServer} {
		t.Run(name, func(t *testing.T) {
			srv := start(h)
			defer srv.Close()
			fn(t, srv.URL)
		})
	}
}

func TestEventsReachTheClientAsTheyAreSent(t *testing.T) {
	progress := progressAfter
	progressAfter = 100 * time.Millisecond
	defer func() { progressAfter = progress }()

	finish := make(chan struct{}, 1)
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-finish
		fmt.Fprint(w, "data: last\n\n")
	}, func(t *testing.T, base string) {
		r := newRig(t)
		resp, err := r.client.Get(base + "/events")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		if line, err := br.ReadString('\n'); err != nil || line != "data: first\n" {
			t.Fatalf("first event = %q, %v; it must not wait for the stream to end", line, err)
		}
		// Meanwhile the history shows the request, with what has arrived.
		running := r.waitFlow(t, "in progress with the first event", func(f *Flow) bool {
			return f.InProgress && f.StatusCode == 200 && f.Response.BodyString() == "data: first\n\n"
		})
		finish <- struct{}{}
		if rest, err := io.ReadAll(br); err != nil || !strings.HasSuffix(string(rest), "data: last\n\n") {
			t.Fatalf("rest of the stream = %q, %v", rest, err)
		}
		done := r.waitFlow(t, "complete", func(f *Flow) bool { return !f.InProgress })
		if done.ID != running.ID || done.Response.BodyString() != "data: first\n\ndata: last\n\n" {
			t.Fatalf("complete flow #%d (first seen as #%d) has body %q", done.ID, running.ID, done.Response.BodyString())
		}
		if running.Response.BodyString() != "data: first\n\n" {
			t.Fatal("a flow that was already reported changed")
		}
	})
}

// A stream is passed on even when responses are held or rewritten: it never
// ends, so there would be nothing to show.
func TestEventStreamsAreNotHeldBack(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		fmt.Fprint(w, "data: now\n\n")
		w.(http.Flusher).Flush()
		<-stop
	}))
	defer srv.Close()
	defer close(stop)
	r := newRig(t, func(p *Proxy) {
		p.SetRewriter(func(_, _ string, raw []byte) []byte { return raw })
		p.Interceptor().SetEnabled(true)
		p.Interceptor().SetInterceptResponses(true)
		p.OnHold(func(h *Held) { p.Interceptor().Resolve(h.ID, DecisionForward, nil) })
	})
	resp, err := r.client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: now\n" {
		t.Fatalf("event = %q, %v", line, err)
	}
}

func TestResponsesWithoutABodyKeepTheirHeaders(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/cached":
			w.Header().Set("Etag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Content-Length", "123456")
		}
	}, func(t *testing.T, base string) {
		r := newRig(t)
		resp, err := r.client.Head(base + "/file")
		if err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Content-Length") != "123456" {
			t.Errorf("HEAD: Content-Length = %q, want the server's 123456", resp.Header.Get("Content-Length"))
		}
		f := r.waitFlow(t, "the HEAD request", func(f *Flow) bool { return f.Method == "HEAD" })
		if !strings.Contains(string(f.Response.Raw), "Content-Length: 123456\r\n") {
			t.Errorf("history shows\n%s", f.Response.Raw)
		}
		for path, status := range map[string]int{"/empty": 204, "/cached": 304} {
			resp, err := r.client.Get(base + path)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != status || resp.Header.Get("Content-Length") != "" {
				t.Errorf("%s: status %d, Content-Length %q", path, resp.StatusCode, resp.Header.Get("Content-Length"))
			}
			resp.Body.Close()
		}
	})
}

// rawServer answers every request with 200 and reports each head it receives,
// as sent: net/http's server refuses some request lines other servers accept.
func rawServer(t *testing.T, secure bool) (base string, heads <-chan string) {
	t.Helper()
	var ln net.Listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	scheme := "http"
	if secure {
		scheme = "https"
		leaf, err := newTestCA(t).CertForName("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					var head strings.Builder
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" {
							break
						}
						head.WriteString(line)
					}
					got <- head.String()
					fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}
			}()
		}
	}()
	return scheme + "://" + ln.Addr().String(), got
}

// The proxy adds nothing to a request and changes nothing in it but the headers
// that are about the connection.
func TestRequestsArriveAsTheyWereSent(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			base, heads := rawServer(t, secure)
			r := newRig(t)
			for _, target := range []string{"/a%2Fb", "/x/%2e%2e%2f%2e%2e/etc", "/a|b<c>", "/;x=%41?q=a|b&r=%zz", "//double//slash", "/?", "/100%", "/a b"} {
				conn := dialVia(t, r.Proxy, base)
				fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: test\r\nProxy-Connection: keep-alive\r\nX-One: 1\r\n\r\n", conn.absolute(target))
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("%s: %v %v", target, resp, err)
				}
				conn.Close()
				host := "test"
				if !secure {
					host = strings.TrimPrefix(base, "http://") // the URL's wins over the header's
				}
				if got, want := <-heads, "GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\nX-One: 1\r\n"; got != want {
					t.Errorf("the server got\n%q, want\n%q", got, want)
				}
				f := r.waitFlow(t, "for "+target, func(f *Flow) bool { return f.Path == target })
				if !strings.HasPrefix(string(f.Request.Raw), "GET "+target+" HTTP/1.1\r\n") {
					t.Errorf("history shows %q", f.Request.Raw)
				}
			}
			// An empty POST announces that it is empty instead of being chunked.
			resp, err := r.client.Post(base+"/empty", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := <-heads; !strings.Contains(got, "Content-Length: 0\r\n") || strings.Contains(got, "Transfer-Encoding") {
				t.Errorf("empty POST arrived as\n%s", got)
			}
		})
	}
}

// tunnel is a raw client connection through the proxy.
type tunnel struct {
	net.Conn
	base string // for plain HTTP, which names the whole URL
}

// absolute returns target as it goes on the request line.
func (c tunnel) absolute(target string) string { return c.base + target }

// dialVia opens a raw connection for base through the proxy: into a CONNECT
// tunnel for https, straight to the proxy for http.
func dialVia(t *testing.T, p *Proxy, base string) tunnel {
	t.Helper()
	if strings.HasPrefix(base, "http://") {
		conn, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		return tunnel{conn, base}
	}
	raw, _ := openPlainTunnel(t, p, strings.TrimPrefix(base, "https://"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.ca.RootCertPEM())
	conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	return tunnel{conn, ""}
}

// A server may close a connection it considers idle just as the next request
// goes out on it. The request then goes out again on a new one.
func TestRequestOnAClosedConnectionIsSentAgain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			first := conns.Add(1) == 1
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for n := 0; ; n++ {
					if _, err := http.ReadRequest(br); err != nil || first && n == 1 {
						return // hang up instead of answering the second request
					}
					fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
			}()
		}
	}()
	r := newRig(t)
	for i := 0; i < 2; i++ {
		resp, err := r.client.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "ok" {
			t.Fatalf("request %d: %d %q", i+1, resp.StatusCode, body)
		}
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("the server saw %d connections, want 2", n)
	}
}

func TestServerConnectionsAreReused(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		fmt.Fprint(w, r.RemoteAddr)
	}, func(t *testing.T, base string) {
		r := newRig(t)
		r.client.Transport.(*http.Transport).MaxConnsPerHost = 6 // as browsers do
		var mu sync.Mutex
		from := map[string]bool{}
		var wg sync.WaitGroup
		for i := 0; i < 60; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := r.client.Get(base)
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				mu.Lock()
				from[string(b)] = true
				mu.Unlock()
			}()
		}
		wg.Wait()
		if len(from) > 8 {
			t.Fatalf("60 requests over 6 browser connections opened %d connections to the server", len(from))
		}
	})
}

// A client that asks before sending a body must get the go-ahead at once, or it
// waits a second or more on every upload.
func TestExpectContinueIsAnswered(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "got %s", b)
	}, func(t *testing.T, base string) {
		r := newRig(t)
		conn := dialVia(t, r.Proxy, base)
		start := time.Now()
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n", conn.absolute("/upload"))
		br := bufio.NewReader(conn)
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "HTTP/1.1 100 ") {
			t.Fatalf("instead of 100 Continue: %q, %v", line, err)
		}
		_, _ = br.ReadString('\n')
		fmt.Fprint(conn, "data")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "got data" {
			t.Fatalf("body = %q", body)
		}
		if d := time.Since(start); d > 800*time.Millisecond {
			t.Fatalf("the upload took %v", d)
		}
	})
}

func TestServerIsToldWhenTheClientLeaves(t *testing.T) {
	arrived, gone := make(chan struct{}), make(chan struct{})
	servers(t, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-r.Context().Done():
			gone <- struct{}{}
		case <-time.After(10 * time.Second):
		}
	}, func(t *testing.T, base string) {
		r := newRig(t)
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/slow", nil)
		go func() { <-arrived; cancel() }()
		if _, err := r.client.Do(req); err == nil {
			t.Fatal("the request should have been canceled")
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Fatal("the request kept running on the server after the browser gave up on it")
		}
		f := r.waitFlow(t, "the canceled request", func(f *Flow) bool { return !f.InProgress })
		if !strings.Contains(f.Error, "client closed the connection") {
			t.Fatalf("recorded as %q", f.Error)
		}
	})
}

// A request the browser sent just before it left, like a click on "log out"
// with the tab closing, still reaches the server.
func TestRequestSentBeforeLeavingStillArrives(t *testing.T) {
	arrived := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { arrived <- r.URL.Path }))
	defer srv.Close()
	r := newRig(t)
	conn := dialVia(t, r.Proxy, srv.URL)
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n", conn.absolute("/logout"))
	conn.Close()
	select {
	case path := <-arrived:
		if path != "/logout" {
			t.Fatalf("got %s", path)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
}

// When the server breaks off, the client must be able to tell: a page or a
// download that ends early isn't complete.
func TestBrokenResponseIsNotPassedOffAsComplete(t *testing.T) {
	for name, head := range map[string]string{
		"length":  "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart",
		"chunked": "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if conn, err := ln.Accept(); err == nil {
					_, _ = http.ReadRequest(bufio.NewReader(conn))
					fmt.Fprint(conn, head)
					conn.Close()
				}
			}()
			r := newRig(t)
			resp, err := r.client.Get("http://" + ln.Addr().String() + "/")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err == nil {
				t.Fatalf("the client took %q for the whole response", body)
			}
			f := r.waitFlow(t, "the broken response", func(f *Flow) bool { return true })
			if f.Response.BodyString() != "part" || !strings.HasPrefix(f.Error, "response body: ") {
				t.Fatalf("recorded body %q, error %q", f.Response.BodyString(), f.Error)
			}
		})
	}
}

// Nothing is relayed or recorded after Stop, on connections made before it
// either.
func TestStopEndsOpenTunnels(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }, func(t *testing.T, base string) {
		r := newRig(t)
		resp, err := r.client.Get(base)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		start := time.Now()
		if err := r.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("stopping an idle proxy took %v", d)
		}
		if resp, err := r.client.Get(base); err == nil {
			resp.Body.Close()
			t.Fatal("a request went through after Stop")
		}
		if n := len(r.flows()); n != 1 {
			t.Fatalf("%d flows recorded, want the one before Stop", n)
		}
	})
}

func TestStopCutsStreamsAfterAGracePeriod(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	r := newRig(t)
	resp, err := r.client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := r.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("Stop took %v with an endless response open", d)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("the stream should have been cut")
	}
}

// Match & replace works on the text of a response, also when it arrives
// compressed, as nearly all do.
func TestRulesSeeCompressedResponsesUnpacked(t *testing.T) {
	page := strings.Repeat(`{"admin":false},`, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, page)
		zw.Close()
	}))
	defer srv.Close()
	var on atomic.Bool
	r := newRig(t, func(p *Proxy) {
		p.SetRewriter(func(phase, _ string, raw []byte) []byte {
			if phase != "response" || !on.Load() {
				return raw
			}
			return bytes.ReplaceAll(raw, []byte("false"), []byte("true"))
		})
	})
	get := func() (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := r.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, b
	}
	if resp, _ := get(); resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatal("a response no rule changes should stay as the server sent it")
	}
	on.Store(true)
	resp, body := get()
	if resp.Header.Get("Content-Encoding") != "" || string(body) != strings.ReplaceAll(page, "false", "true") {
		t.Fatalf("rewritten response: encoding %q, body %.60q", resp.Header.Get("Content-Encoding"), body)
	}
}

func TestResponsesAreOnlyHeldBackForRulesThatApply(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "start")
		w.(http.Flusher).Flush()
		<-stop
	}))
	defer srv.Close()
	defer close(stop)
	r := newRig(t, func(p *Proxy) {
		p.SetRewriter(func(_, _ string, raw []byte) []byte { return raw })
		p.SetRewriteFilter(func(phase, host string) bool { return phase == "response" && host == "other.example" })
	})
	resp, err := r.client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != "start" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestPassthroughLeavesTLSAlone(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "direct") }))
	defer srv.Close()
	r := newRig(t, func(p *Proxy) { p.SetPassthrough(func(host string) bool { return host == "127.0.0.1" }) })
	// The client trusts only the server's own certificate, as a pinning app does.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	resp, err := r.client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct" {
		t.Fatalf("body = %q", body)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(r.flows()); n != 0 {
		t.Fatalf("%d flows recorded for a host that is passed through", n)
	}
}

func TestRefusedCertificateIsRecordedOnce(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	r := newRig(t)
	r.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	for i := 0; i < 3; i++ {
		if resp, err := r.client.Get(srv.URL); err == nil {
			resp.Body.Close()
			t.Fatal("this client doesn't trust Kanca")
		}
	}
	f := r.waitFlow(t, "a refused certificate", func(f *Flow) bool { return f.Method == http.MethodConnect })
	if !strings.Contains(f.Error, "refused Kanca's certificate") || "https://"+f.Host != srv.URL {
		t.Fatalf("recorded %q for %s", f.Error, f.Host)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(r.flows()); n != 1 {
		t.Fatalf("%d flows for three attempts, want 1", n)
	}
}

// Servers that only know key exchange without forward secrecy still work in
// browsers, so they must work through Kanca.
func TestOldServersStayReachable(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "old") }))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	srv.StartTLS()
	defer srv.Close()
	r := newRig(t)
	resp, err := r.client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "old" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestOversizedHeadersAreRefused(t *testing.T) {
	r := newRig(t)
	conn, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		fmt.Fprint(conn, "GET http://example.com/ HTTP/1.1\r\n")
		line := []byte("X-Filler: " + strings.Repeat("a", 1000) + "\r\n")
		for i := 0; i < 4000; i++ {
			if _, err := conn.Write(line); err != nil {
				return
			}
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", resp.StatusCode)
	}
	if err != nil && !strings.Contains(err.Error(), "reset") {
		t.Fatalf("want an answer or a closed connection, got %v", err)
	}
}

// startRemote starts a proxy that takes its client for another device.
func startRemote(t *testing.T, setup func(*Proxy)) *rig {
	t.Helper()
	return newRig(t, func(p *Proxy) {
		p.remoteClient = func(net.Conn) bool { return true }
		if setup != nil {
			setup(p)
		}
	})
}

// Other devices may use the proxy, but not as a way into services that listen
// only for this computer.
func TestOtherDevicesCannotReachLocalServices(t *testing.T) {
	servers(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secret") }, func(t *testing.T, base string) {
		_, port, _ := net.SplitHostPort(base[strings.Index(base, "://")+3:])
		scheme, _, _ := strings.Cut(base, "://")
		r := startRemote(t, nil)
		for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "[::ffff:127.0.0.1]"} {
			resp, err := r.client.Get(scheme + "://" + host + ":" + port + "/")
			if err != nil {
				continue // no certificate for some of these names; not reached either
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "secret") {
				t.Errorf("%s: another device got %d %s", host, resp.StatusCode, body)
			}
		}
		// A target is meant to be reached, e.g. the site under development.
		allowed := startRemote(t, func(p *Proxy) { p.SetLocalAccess(func(host string) bool { return host == "127.0.0.1" }) })
		resp, err := allowed.client.Get(base)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "secret" {
			t.Fatalf("a target should be reachable: %d %s", resp.StatusCode, body)
		}
	})
}

func TestAddressesPrivateToThisComputer(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:80": true, "127.8.8.8:80": true, "[::1]:80": true, "[::ffff:127.0.0.1]:80": true,
		"0.0.0.0:80": true, "[::]:80": true, "169.254.169.254:80": true, "[fe80::1%en0]:80": true, "nonsense": true,
		"192.168.1.20:80": false, "10.0.0.1:80": false, "93.184.215.14:443": false, "[2606:2800::1]:443": false,
	} {
		if got := isPrivateToHost(addr); got != want {
			t.Errorf("isPrivateToHost(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestDecodingStopsAtALimit(t *testing.T) {
	limit := maxDecodedBytes
	maxDecodedBytes = 1 << 20
	defer func() { maxDecodedBytes = limit }()

	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	_, _ = zw.Write(make([]byte, 3<<20))
	zw.Close()
	h := http.Header{"Content-Encoding": {"gzip"}}
	out, enc := DecodeBody(h, bomb.Bytes())
	if enc != "gzip" || len(out) != maxDecodedBytes {
		t.Fatalf("decoded %d bytes (%q), want the first %d", len(out), enc, maxDecodedBytes)
	}

	// A response that is cut short is readable as far as it goes.
	var small bytes.Buffer
	zw = gzip.NewWriter(&small)
	fmt.Fprint(zw, strings.Repeat("words that compress ", 5000))
	zw.Close()
	out, enc = DecodeBody(h, small.Bytes()[:small.Len()/2])
	if enc != "gzip" || !strings.HasPrefix(string(out), "words that compress") {
		t.Fatalf("half a gzip body decoded to %d bytes (%q)", len(out), enc)
	}
	if out, enc = DecodeBody(h, []byte("not gzip at all")); enc != "" || string(out) != "not gzip at all" {
		t.Fatalf("a mislabelled body became %q (%q)", out, enc)
	}
}

func TestBodySharesMemoryWithRaw(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", 1000)) }))
	defer srv.Close()
	r := newRig(t)
	resp, err := r.client.Post(srv.URL, "text/plain", strings.NewReader(strings.Repeat("y", 1000)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f := r.waitFlow(t, "recorded", func(*Flow) bool { return true })
	for name, m := range map[string]Message{"request": f.Request, "response": f.Response} {
		if len(m.Body) != 1000 || &m.Raw[len(m.Raw)-1] != &m.Body[999] {
			t.Errorf("%s: the body is stored twice", name)
		}
	}
}

func newTestCA(t *testing.T) *cert.Authority {
	t.Helper()
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
