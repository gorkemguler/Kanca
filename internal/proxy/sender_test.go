package proxy_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// The Host header is part of the request, not its address: a forged one must
// arrive at the server under test, and nowhere else.
func TestSendGoesToTheGivenHostWhateverTheRequestSays(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host)
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request for the server under test reached another one")
	}))
	defer other.Close()
	addr, elsewhere := strings.TrimPrefix(srv.URL, "http://"), strings.TrimPrefix(other.URL, "http://")

	for raw, want := range map[string]string{
		"GET /x HTTP/1.1\r\nHost: " + elsewhere + "\r\n\r\n":                         elsewhere,
		"GET /x HTTP/1.1\r\nHost: forged.invalid\r\n\r\n":                            "forged.invalid",
		"GET http://" + elsewhere + "/x HTTP/1.1\r\nHost: " + elsewhere + "\r\n\r\n": elsewhere,
	} {
		f := proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte(raw), "http", addr)
		if f.Error != "" {
			t.Fatalf("Send should reach %s whatever the Host header says: %s", addr, f.Error)
		}
		if got := f.Response.BodyString(); got != want {
			t.Fatalf("server saw Host %q, want %q", got, want)
		}
		if f.URL != "http://"+addr+"/x" {
			t.Fatalf("URL = %q, want the server actually reached", f.URL)
		}
	}
}

// recordingServer accepts connections, reads until the client stops sending
// and answers what respond returns. It reports what it received, verbatim.
func recordingServer(t *testing.T, respond func(got string) string) (addr string, got <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 64<<10)
				var all []byte
				_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
				for {
					n, err := conn.Read(buf)
					all = append(all, buf[:n]...)
					if err != nil {
						break
					}
				}
				ch <- string(all)
				_, _ = io.WriteString(conn, respond(string(all)))
			}()
		}
	}()
	return ln.Addr().String(), ch
}

func okResponse(string) string { return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" }

// What is typed is what is sent: tests for request smuggling, path traversal
// or odd headers depend on every byte.
func TestSendWritesTheRequestAsTyped(t *testing.T) {
	addr, got := recordingServer(t, okResponse)
	s := proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second})
	for _, raw := range []string{
		"GET /static/%2e%2e%2f%2e%2e%2fetc/passwd HTTP/1.1\r\nHost: a\r\n\r\n",
		"GET /a|b\"<c>?q=100% HTTP/1.1\r\nhost: a\r\nx-lower: 1\r\nB: 2\r\nA: 1\r\nB: 3\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
		"GET / HTTP/1.1\r\nHost: a\r\nX-Space : before the colon\r\n folded\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n\x00\xff\xfe",
		"GET /two words HTTP/1.1\r\nHost: a\r\n\r\n",
	} {
		f := s.Send(context.Background(), []byte(raw), "http", addr)
		if sent := <-got; sent != raw {
			t.Errorf("typed %q\nsent  %q", raw, sent)
		}
		if f.Error != "" || f.StatusCode != 200 || string(f.Request.Raw) != raw {
			t.Errorf("%q: status %d, error %q, recorded as %q", raw, f.StatusCode, f.Error, f.Request.Raw)
		}
	}
}

func TestSendRepairsOnlyWhatCannotBeMeant(t *testing.T) {
	addr, got := recordingServer(t, okResponse)
	s := proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second})
	for raw, want := range map[string]string{
		// Copied from a tool that shows HTTP/2.
		"GET / HTTP/2\r\nHost: a\r\n\r\n": "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
		// Pasted text, with the line endings of a text file, or without the last empty line.
		"GET / HTTP/1.1\nHost: a\nX: 1\n\nbody\nstays": "GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\nbody\nstays",
		"GET / HTTP/1.1\r\nHost: a":                    "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
	} {
		s.Send(context.Background(), []byte(raw), "http", addr)
		if sent := <-got; sent != want {
			t.Errorf("typed %q\nsent  %q\nwant  %q", raw, sent, want)
		}
	}
	for _, raw := range []string{"", "\r\n\r\n", "hello", "GET /", "GET / FTP/1.1\r\n\r\n"} {
		if f := s.Send(context.Background(), []byte(raw), "http", addr); !strings.Contains(f.Error, "first line") {
			t.Errorf("%q: error %q", raw, f.Error)
		}
	}
}

func TestSendExplainsWhyThereIsNoResponse(t *testing.T) {
	addr, _ := recordingServer(t, func(string) string { time.Sleep(time.Second); return "" })
	s := proxy.NewSender(proxy.SenderConfig{Timeout: 200 * time.Millisecond})
	f := s.Send(context.Background(), []byte("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nab"), "http", addr)
	if !strings.Contains(f.Error, "Content-Length announces 9 bytes but the body has 2") {
		t.Errorf("error = %q", f.Error)
	}
	closes, _ := recordingServer(t, func(string) string { return "" })
	f = proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "http", closes)
	if !strings.Contains(f.Error, "closed the connection without") {
		t.Errorf("error = %q", f.Error)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	f = proxy.NewSender(proxy.SenderConfig{}).Send(ctx, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "http", addr)
	if f.Error != "canceled" || time.Since(start) > 700*time.Millisecond {
		t.Errorf("canceled after %v with error %q", time.Since(start), f.Error)
	}
}

func TestSendSkipsInformationalResponses(t *testing.T) {
	addr, _ := recordingServer(t, func(string) string {
		return "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\ndone"
	})
	f := proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "http", addr)
	if f.StatusCode != 201 || f.Response.BodyString() != "done" {
		t.Fatalf("got %d %q (%s)", f.StatusCode, f.Response.BodyString(), f.Error)
	}
}

// countConns starts a server that counts the connections made to it.
func countConns(t *testing.T, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			n.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestKeepAliveSenderReusesConnections(t *testing.T) {
	srv, conns := countConns(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", r.Method, b)
	})
	addr := strings.TrimPrefix(srv.URL, "https://")
	s := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true, KeepAlive: true})
	defer s.Close()
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				body := fmt.Sprintf("%d-%d", worker, i)
				raw := fmt.Sprintf("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				if f := s.Send(context.Background(), []byte(raw), "https", addr); f.Response.BodyString() != "POST "+body {
					t.Errorf("sent %s, got %q (%s)", body, f.Response.BodyString(), f.Error)
				}
			}
		}()
	}
	wg.Wait()
	if n := conns.Load(); n > 8 {
		t.Errorf("200 requests from 8 workers opened %d connections", n)
	}

	// A request that servers may disagree about must not share a connection.
	before := conns.Load()
	for i := 0; i < 2; i++ {
		s.Send(context.Background(), []byte("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), "https", addr)
	}
	if n := conns.Load() - before; n != 2 {
		t.Errorf("2 oddly framed requests used %d new connections", n)
	}
}

func TestPlainSenderUsesAConnectionPerRequest(t *testing.T) {
	srv, conns := countConns(t, func(w http.ResponseWriter, r *http.Request) {})
	addr := strings.TrimPrefix(srv.URL, "https://")
	s := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true})
	for i := 0; i < 3; i++ {
		if f := s.Send(context.Background(), []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "https", addr); f.StatusCode != 200 {
			t.Fatal(f.Error)
		}
	}
	if n := conns.Load(); n != 3 {
		t.Fatalf("3 requests used %d connections, want one each", n)
	}
}

// hangsUpOnReuse answers the first request of each connection and then closes
// it when the second one arrives, as a server does whose idle timeout ends just
// then.
func hangsUpOnReuse(t *testing.T) (addr string, received *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				n.Add(1)
				fmt.Fprint(conn, okResponse(""))
				if _, err := http.ReadRequest(br); err == nil {
					n.Add(1)
				}
			}()
		}
	}()
	return ln.Addr().String(), &n
}

func TestOnlyHarmlessRequestsAreSentAgain(t *testing.T) {
	for method, want := range map[string]struct {
		error    bool
		received int32
	}{"GET": {false, 3}, "DELETE": {true, 2}} {
		addr, received := hangsUpOnReuse(t)
		s := proxy.NewSender(proxy.SenderConfig{KeepAlive: true})
		raw := []byte(method + " / HTTP/1.1\r\nHost: a\r\n\r\n")
		if f := s.Send(context.Background(), raw, "http", addr); f.StatusCode != 200 {
			t.Fatal(f.Error)
		}
		f := s.Send(context.Background(), raw, "http", addr)
		if (f.Error != "") != want.error {
			t.Errorf("%s on a connection the server closed: error %q", method, f.Error)
		}
		time.Sleep(20 * time.Millisecond)
		if n := received.Load(); n != want.received {
			t.Errorf("%s: the server received %d requests, want %d", method, n, want.received)
		}
		s.Close()
	}
}

// An idle connection the server closed isn't used again, for any method.
func TestClosedIdleConnectionsAreNotUsed(t *testing.T) {
	srv, _ := countConns(t, func(w http.ResponseWriter, r *http.Request) {})
	addr := strings.TrimPrefix(srv.URL, "https://")
	s := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true, KeepAlive: true})
	defer s.Close()
	for i := 0; i < 5; i++ {
		f := s.Send(context.Background(), []byte("DELETE / HTTP/1.1\r\nHost: a\r\n\r\n"), "https", addr)
		if f.StatusCode != 200 {
			t.Fatalf("request %d: %s", i+1, f.Error)
		}
		srv.CloseClientConnections()
		time.Sleep(20 * time.Millisecond)
	}
}
