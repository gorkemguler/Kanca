package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"
)

// This file exposes the proxy's HTTP wire codec and a standalone sender for
// requests made outside the intercepting listener.

// ParseRawRequest converts raw HTTP/1.1 request bytes (as edited in the UI)
// into an *http.Request targeting scheme://host. It is the exported form of
// the parser the proxy uses for edited requests.
func ParseRawRequest(raw []byte, scheme, host string) (*http.Request, error) {
	return rawToRequest(raw, scheme, host)
}

// SerializeRequest renders req + body into the raw form shown in the UI.
func SerializeRequest(req *http.Request, body []byte) []byte {
	return requestToRaw(req, body)
}

// SerializeResponse renders resp + body into raw form.
func SerializeResponse(resp *http.Response, body []byte) []byte {
	return responseToRaw(resp, body)
}

// Sender issues one-off requests for the repeater, the intruder, scans and AI
// assistants. It writes a request to the wire as it is given: net/http would
// sort and rename headers, decode parts of the path, and refuse the malformed
// requests that some tests consist of. It is safe for concurrent use.
type Sender struct {
	timeout   time.Duration
	keepAlive bool
	dialer    *net.Dialer
	tls       *tls.Config

	mu     sync.Mutex
	idle   map[string][]*wireConn
	closed bool
}

// SenderConfig tunes a Sender.
type SenderConfig struct {
	// Timeout covers a whole exchange, from connecting to the end of the
	// response. The default is 30 seconds.
	Timeout          time.Duration
	InsecureUpstream bool
	// KeepAlive reuses connections, which scans and attacks need for speed. An
	// idempotent request then goes out again if the server had just closed the
	// one it was given. Without it every request is sent exactly once, on a
	// connection of its own that no earlier request can have left in an odd
	// state.
	KeepAlive bool
}

// NewSender builds a Sender. Close it when done if it keeps connections alive.
func NewSender(cfg SenderConfig) *Sender {
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &Sender{
		timeout:   cfg.Timeout,
		keepAlive: cfg.KeepAlive,
		dialer:    newDialer(),
		tls:       upstreamTLS(cfg.InsecureUpstream),
		idle:      make(map[string][]*wireConn),
	}
}

// Close closes idle connections. Requests under way finish normally.
func (s *Sender) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, conns := range s.idle {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	clear(s.idle)
}

// Send writes a raw request to scheme://host and returns a fully-populated
// Flow describing the exchange. host is where it goes; the Host header is part
// of the request and may say something else. Only two things are changed on the
// way: Accept-Encoding, so the answer is readable (see LimitAcceptEncoding), and
// an HTTP/2 version copied from another tool. Redirects aren't followed.
func (s *Sender) Send(ctx context.Context, raw []byte, scheme, host string) *Flow {
	f := &Flow{ID: nextFlowID(), Scheme: scheme, Host: host, Started: time.Now()}
	defer func() { f.Duration = time.Since(f.Started).Milliseconds() }()

	m, err := readRawMessage(raw)
	if err != nil {
		f.Error = err.Error()
		return f
	}
	if host == "" {
		host = m.headers.Get("Host")
		f.Host = host
	}
	f.Method, f.Path = m.method, m.target
	f.URL = scheme + "://" + host + originForm(m.target)
	f.Request = newMessage(m.raw, len(m.body), m.headers, int64(len(m.body)), false)
	if host == "" {
		f.Error = "no host to send this to"
		return f
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	resp, body, err := s.exchange(ctx, m, scheme, host)
	if resp != nil {
		f.StatusCode = resp.StatusCode
		f.Response = newMessage(responseToRaw(resp, body), len(body), resp.Header, resp.ContentLength, errors.Is(err, errBodyTooLarge))
	}
	if err != nil && !errors.Is(err, errBodyTooLarge) {
		f.Error = s.explain(ctx, err, m, resp != nil)
	}
	return f
}

// explain describes a failed exchange.
func (s *Sender) explain(ctx context.Context, err error, m *rawMessage, responded bool) string {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return "canceled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded):
		msg := fmt.Sprintf("no complete response within %s", s.timeout)
		if n := declaredLength(m.headers); n > int64(len(m.body)) && !responded {
			msg += fmt.Sprintf(": Content-Length announces %d bytes but the body has %d, so the server is probably waiting for the rest", n, len(m.body))
		}
		return msg
	case responded:
		return "response body: " + err.Error()
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "the server closed the connection without a complete response"
	}
	return err.Error()
}

// rawMessage is a raw request and what its first lines say.
type rawMessage struct {
	raw, body      []byte
	method, target string
	headers        http.Header
	// plain reports that the request is framed the ordinary way: servers agree
	// on where it ends, so its connection can carry another one.
	plain bool
}

// readRawMessage takes a raw request apart, leaving everything as it is that
// doesn't keep it from being sent.
func readRawMessage(raw []byte) (*rawMessage, error) {
	head, body := splitMessage(raw)
	crlf := "\r\n"
	if !bytes.Contains(head, []byte(crlf)) {
		// Pasted text: only its line endings are wrong.
		head = bytes.ReplaceAll(head, []byte("\n"), []byte(crlf))
	}
	line, headers, _ := strings.Cut(string(head), "\n")
	method, target, proto, ok := splitRequestLine(line)
	if !ok {
		return nil, errRequestLine
	}
	if strings.HasPrefix(proto, "HTTP/2") || strings.HasPrefix(proto, "HTTP/3") {
		line = method + " " + target + " HTTP/1.1\r"
	}
	m := &rawMessage{method: method, target: target, headers: http.Header{}, plain: true}
	lines := strings.SplitAfter(headers, "\n")
	for i, l := range lines {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			m.plain = m.plain && l == ""
			continue
		}
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, "Accept-Encoding") {
			if h := (http.Header{"Accept-Encoding": {value}}); LimitAcceptEncoding(h) {
				value = h.Get("Accept-Encoding")
				lines[i] = name + ": " + value + crlf
			}
		}
		if textproto.TrimString(name) != name {
			m.plain = false // a space around the name, or a folded line
		}
		m.headers.Add(textproto.TrimString(name), value)
	}
	head = []byte(line + "\n" + strings.Join(lines, ""))
	m.raw = joinMessage(head, body)
	m.body = m.raw[len(m.raw)-len(body):]

	lengths := m.headers["Content-Length"]
	if len(m.headers["Transfer-Encoding"]) > 0 || len(lengths) > 1 ||
		len(lengths) == 0 && len(body) > 0 || len(lengths) == 1 && declaredLength(m.headers) != int64(len(body)) {
		m.plain = false
	}
	return m, nil
}

// exchange sends m and reads the response. The body it returns is what arrived,
// even when there is an error.
func (s *Sender) exchange(ctx context.Context, m *rawMessage, scheme, host string) (*http.Response, []byte, error) {
	port := "443"
	if scheme == "http" {
		port = "80"
	}
	addr := withPort(host, port)
	reuse := s.keepAlive && m.plain
	for {
		var c *wireConn
		if reuse {
			c = s.take(scheme + "://" + addr)
		}
		reused := c != nil
		if !reused {
			var err error
			if c, err = s.connect(ctx, scheme, addr); err != nil {
				return nil, nil, err
			}
		}
		resp, body, err := c.roundTrip(ctx, m)
		if err != nil {
			_ = c.Close()
			if reused && resp == nil && ctx.Err() == nil && c.untouched && idempotent(m.method) {
				// The server closed the idle connection as the request went out.
				reuse = false
				continue
			}
			return resp, body, err
		}
		if reuse && !resp.Close && resp.StatusCode != http.StatusSwitchingProtocols && c.br.Buffered() == 0 {
			s.park(c)
		} else {
			_ = c.Close()
		}
		return resp, body, nil
	}
}

// idempotent reports whether sending a request twice does no harm.
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}
