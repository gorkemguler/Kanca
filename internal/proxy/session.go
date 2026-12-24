package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// maxHeadBytes bounds a request line plus headers, as net/http's server does.
const maxHeadBytes = 1 << 20

// headReader bounds how much is read while a request's headers arrive.
type headReader struct {
	r    io.Reader
	left int64 // negative means no limit
}

var errHeadTooLarge = errors.New("proxy: request headers exceed 1 MiB")

func (h *headReader) Read(b []byte) (int, error) {
	if h.left < 0 {
		return h.r.Read(b)
	}
	if h.left == 0 {
		return 0, errHeadTooLarge
	}
	if int64(len(b)) > h.left {
		b = b[:h.left]
	}
	n, err := h.r.Read(b)
	h.left -= int64(n)
	return n, err
}

// session serves the requests of one client connection, in order: a connection
// made to the proxy, or the one inside a CONNECT tunnel.
type session struct {
	p      *Proxy
	client *clientConn // the underlying connection, as tracked for Stop
	conn   net.Conn    // where responses are written
	src    *headReader // conn's read side
	br     *bufio.Reader

	// remote reports that the client is another device.
	remote bool
	// scheme and authority say where a tunnel leads. They are empty on a
	// connection made to the proxy, where each request names its server.
	scheme, authority string
	// transport sends this session's requests to the servers.
	transport *http.Transport

	// peek delivers the result of a pending look at the connection; see watch.
	peek chan error
	// closing reports that the connection ends after the current response.
	closing bool
}

func newSession(p *Proxy, client *clientConn, conn net.Conn) *session {
	src := &headReader{r: conn, left: -1}
	return &session{p: p, client: client, conn: conn, src: src, br: bufio.NewReader(src)}
}

// serve handles requests until either side ends the connection.
func (s *session) serve() {
	for !s.closing {
		if !s.p.setIdle(s.client, true) || s.wait() != nil {
			return
		}
		if !s.p.setIdle(s.client, false) {
			return
		}
		req, target, err := s.readRequest()
		if err != nil {
			if !hungUp(err) {
				s.closing = true
				s.respond(nil, http.StatusBadRequest, "Kanca couldn't read this request: "+err.Error())
			}
			return
		}
		s.closing = req.Close || !req.ProtoAtLeast(1, 1)
		if !s.handle(req, target) {
			return
		}
	}
}

// hungUp reports whether a read failed because the client left.
func hungUp(err error) bool {
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &ne)
}

// wait blocks until the client sends something, and returns an error if it
// hangs up instead.
func (s *session) wait() error {
	if s.peek != nil {
		err := <-s.peek
		s.peek = nil
		return err
	}
	_, err := s.br.Peek(1)
	return err
}

// watch cancels a request whose client hangs up while waiting for the
// response: a download, or a held request, has no use once its page is gone.
// It reads ahead on the connection, so nothing else may until wait returns.
func (s *session) watch(cancel context.CancelFunc) {
	peek := make(chan error, 1)
	s.peek = peek
	br := s.br
	go func() {
		_, err := br.Peek(1)
		if err != nil {
			cancel()
		}
		peek <- err
	}()
}

// readRequest reads the next request's line and headers. target is the request
// target as the client sent it, which can be one net/http refuses.
func (s *session) readRequest() (req *http.Request, target string, err error) {
	s.src.left = maxHeadBytes
	defer func() { s.src.left = -1 }()
	if line := peekLine(s.br); line != nil {
		method, sent, proto, ok := splitRequestLine(string(line))
		if parsed := parsableTarget(sent); ok && method != http.MethodConnect && parsed != sent {
			target = sent
			_, _ = s.br.Discard(len(line))
			rest, _ := s.br.Peek(s.br.Buffered())
			ahead := append([]byte(method+" "+parsed+" "+proto+"\r\n"), rest...)
			s.br = bufio.NewReader(io.MultiReader(bytes.NewReader(ahead), s.src))
		}
	}
	req, err = http.ReadRequest(s.br)
	if err != nil {
		return nil, "", err
	}
	if target == "" {
		target = req.RequestURI
	}
	return req, target, nil
}

// peekLine returns the next line without consuming it, or nil if it can't be
// had: the client left, or the line is longer than the reader's buffer.
func peekLine(br *bufio.Reader) []byte {
	for {
		b, _ := br.Peek(br.Buffered())
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			return b[:i+1]
		}
		if _, err := br.Peek(len(b) + 1); err != nil {
			return nil
		}
	}
}

// handle serves one request. It reports whether the connection can carry on.
func (s *session) handle(req *http.Request, target string) bool {
	scheme, authority := s.scheme, s.authority
	switch {
	case req.Method == http.MethodConnect && authority == "":
		s.connect(req.Host)
		return false
	case req.Method == http.MethodConnect:
		s.closing = true
		return s.respond(req, http.StatusBadRequest, "A CONNECT tunnel can't be opened inside another one.")
	case authority == "" && req.URL.Host == "":
		// Not a proxy request: something talks to the listener directly.
		// Answer only when the Host header names this machine; anything else
		// (e.g. a DNS-rebound page) must not be relayed onward.
		if !s.p.isOwnHost(req.Host) {
			s.closing = true
			return s.respond(req, http.StatusBadRequest, "Kanca is an HTTP proxy: configure your browser to use it instead of requesting it directly.")
		}
		return s.serveBuiltin(req, false)
	case authority == "":
		scheme, authority = strings.ToLower(req.URL.Scheme), req.URL.Host
		if scheme != "http" && scheme != "https" {
			s.closing = true
			return s.respond(req, http.StatusBadRequest, "Kanca only proxies http and https.")
		}
	}
	if isBuiltinAuthority(authority) {
		return s.serveBuiltin(req, true)
	}
	if req.Host == "" {
		req.Host = authority
	}
	return s.exchange(req, originForm(target), scheme, authority)
}

// respond answers a request from the proxy itself, with a line of text.
func (s *session) respond(req *http.Request, status int, text string) bool {
	h := http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	return s.write(req, status, h, []byte(text+"\n"))
}

// write sends a complete response, and reports whether the connection can
// carry on. req may be nil if it couldn't be read.
func (s *session) write(req *http.Request, status int, h http.Header, body []byte) bool {
	resp := &http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Request: req, Header: h,
		Body: bufferedBody(body), ContentLength: int64(len(body)), Close: s.closing,
	}
	return resp.Write(s.conn) == nil && !s.closing
}

// peekedConn reads through r, so bytes already peeked off the connection are
// not lost.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// tlsHandshakeRecord is the first byte of every TLS connection (a handshake
// record carrying the ClientHello).
const tlsHandshakeRecord = 0x16

// connect accepts a tunnel and serves the HTTP inside it. Usually that is
// TLS, which is terminated with a generated leaf certificate; but Chromium also
// tunnels plain ws:// through CONNECT, so a tunnel that doesn't open with a TLS
// handshake is served as plaintext HTTP.
func (s *session) connect(authority string) {
	host := hostOnly(authority)
	if s.p.passes(host) {
		s.passThrough(authority)
		return
	}
	if _, err := io.WriteString(s.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if !s.p.setIdle(s.client, true) {
		return
	}
	first, err := s.br.Peek(1)
	if err != nil {
		return
	}
	var conn net.Conn = &peekedConn{Conn: s.conn, r: s.br}
	scheme := "http"
	if first[0] == tlsHandshakeRecord {
		tlsConn, err := s.p.interceptTLS(conn, host)
		if err != nil {
			s.p.recordDistrust(authority, err)
			return
		}
		defer tlsConn.Close()
		conn, scheme = tlsConn, "https"
	}

	inner := newSession(s.p, s.client, conn)
	inner.scheme, inner.authority, inner.remote = scheme, authority, s.remote
	inner.transport = s.p.newTransport(s.remote)
	defer inner.transport.CloseIdleConnections()
	inner.serve()
}

// interceptTLS completes the handshake with a client as if Kanca were host.
func (p *Proxy) interceptTLS(conn net.Conn, host string) (*tls.Conn, error) {
	leaf, err := p.ca.CertForName(host)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS10,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Honour SNI so wildcard/virtual hosts get the right leaf.
			if hello.ServerName != "" {
				return p.ca.CertForName(hello.ServerName)
			}
			return leaf, nil
		},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// distrustInterval is how often a refused handshake is recorded per host.
// Browsers and apps retry a failing connection over and over.
const distrustInterval = 10 * time.Minute

// recordDistrust adds a client's refusal of Kanca's certificate to the history.
// Nothing else would say why an app stays silent, or a browser shows an error:
// the certificate isn't trusted there, or the app pins its own.
func (p *Proxy) recordDistrust(authority string, err error) {
	var alert *net.OpError
	if !errors.As(err, &alert) || alert.Op != "remote error" {
		return // the client just left, as browsers do with spare connections
	}
	host := hostOnly(authority)
	if isBuiltinAuthority(authority) || !p.hostInScope(host) {
		return
	}
	now := time.Now()
	p.distrustMu.Lock()
	if last, ok := p.distrusted[host]; ok && now.Sub(last) < distrustInterval {
		p.distrustMu.Unlock()
		return
	}
	if len(p.distrusted) > 1000 {
		clear(p.distrusted)
	}
	p.distrusted[host] = now
	p.distrustMu.Unlock()

	raw := []byte(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority))
	p.emit(&Flow{
		ID: nextFlowID(), Scheme: "https", Method: http.MethodConnect, Host: authority,
		URL: "https://" + authority, Started: now,
		Request: newMessage(raw, 0, http.Header{"Host": {authority}}, 0, false),
		Error:   "the client refused Kanca's certificate (" + alert.Err.Error() + "): it isn't trusted there, or the app only accepts its own",
	})
}

// passThrough connects a tunnel to its server without looking inside.
func (s *session) passThrough(authority string) {
	upstream, err := s.p.dial(s.p.ctx, "tcp", withPort(authority, "443"), s.remote)
	if err != nil {
		s.closing = true
		s.respond(nil, failureStatus(err), unreachable(authority, err))
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(s.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if !s.p.setIdle(s.client, true) {
		return
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, err := io.Copy(upstream, s.br)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok && err == nil {
			_ = half.CloseWrite() // the client is done sending; the answer may still be coming
			return
		}
		_ = upstream.Close()
	}()
	_, _ = io.Copy(s.conn, upstream)
	_ = upstream.Close()
	_ = s.conn.Close()
	<-sent
}

// withPort adds the default port to an authority that has none.
func withPort(authority, port string) string {
	if _, _, err := net.SplitHostPort(authority); err == nil {
		return authority
	}
	return net.JoinHostPort(strings.Trim(authority, "[]"), port)
}

// failureStatus is the status for a request whose server couldn't be reached.
func failureStatus(err error) int {
	var local *localOnlyError
	if errors.As(err, &local) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}
