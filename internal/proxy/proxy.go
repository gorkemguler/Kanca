// Package proxy implements Kanca's intercepting HTTP/HTTPS proxy. Clients
// configure it as their system/browser proxy; it records every transaction as
// a Flow, optionally pausing traffic for inspection and editing, then forwards
// it to the intended upstream server.
//
// Intended for authorised web-application security testing against systems the
// operator owns or has permission to assess.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorkemguler/kanca/internal/cert"
)

// Config holds tunables for a Proxy. The zero value is not valid; use it via
// New which fills sensible defaults.
type Config struct {
	// Addr is the listen address, e.g. "127.0.0.1:8080".
	Addr string
	// CA issues per-host leaf certificates for HTTPS interception.
	CA *cert.Authority
	// UpstreamProxy, when set, routes outbound traffic through another proxy.
	UpstreamProxy string
	// InsecureUpstream disables verification of upstream server certificates.
	// Enabled by default because the operator is deliberately inspecting
	// traffic and target environments frequently use self-signed certs.
	InsecureUpstream bool
}

// Proxy is a running (or runnable) intercepting proxy instance.
type Proxy struct {
	cfg         Config
	ca          *cert.Authority
	interceptor *Interceptor
	transport   *http.Transport

	mu       sync.Mutex
	listener net.Listener
	server   *http.Server
	running  bool
	// serveErr holds the background Serve failure, if any (a clean Shutdown
	// reports http.ErrServerClosed and is not stored). Read via ServeErr().
	serveErr error

	// onFlow is called once per completed transaction. May be nil.
	onFlowMu sync.RWMutex
	onFlow   func(*Flow)

	// scopeMu guards the optional in-scope host filter.
	scopeMu sync.RWMutex
	inScope func(host string) bool

	// rewriteMu guards the optional match-and-replace hook. It rewrites the
	// raw bytes of a request ("request") or response ("response") in place on
	// the wire; a nil hook is a no-op.
	rewriteMu sync.RWMutex
	rewrite   func(phase, host string, raw []byte) []byte

	// wsMu guards the optional WebSocket observability hooks.
	wsMu      sync.RWMutex
	onWSOpen  func(id int64, host, url string)
	onWSFrame func(id int64, host, url string, f WSFrame)
	onWSClose func(id int64, host, url string)
}

// New constructs a Proxy. cfg.CA is required.
func New(cfg Config) (*Proxy, error) {
	if cfg.CA == nil {
		return nil, errors.New("proxy: Config.CA is required")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false, // we speak HTTP/1.1 to keep flows editable
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureUpstream, //nolint:gosec // deliberate for interception
			MinVersion:         tls.VersionTLS10,
		},
	}
	p := &Proxy{
		cfg:         cfg,
		ca:          cfg.CA,
		interceptor: newInterceptor(),
		transport:   tr,
	}
	return p, nil
}

// Interceptor exposes the interception controller for the UI layer.
func (p *Proxy) Interceptor() *Interceptor { return p.interceptor }

// SetRewriter installs a match-and-replace hook applied to the raw bytes of
// each request (phase "request") and response (phase "response") before they
// go on the wire. Pass nil to disable rewriting.
func (p *Proxy) SetRewriter(fn func(phase, host string, raw []byte) []byte) {
	p.rewriteMu.Lock()
	p.rewrite = fn
	p.rewriteMu.Unlock()
}

func (p *Proxy) applyRewrite(phase, host string, raw []byte) []byte {
	p.rewriteMu.RLock()
	fn := p.rewrite
	p.rewriteMu.RUnlock()
	if fn == nil {
		return raw
	}
	return fn(phase, host, raw)
}

// OnFlow registers a callback invoked for every completed transaction.
func (p *Proxy) OnFlow(fn func(*Flow)) {
	p.onFlowMu.Lock()
	p.onFlow = fn
	p.onFlowMu.Unlock()
}

// OnHold registers a callback invoked whenever a transaction is paused by the
// interceptor and awaits a decision.
func (p *Proxy) OnHold(fn func(*Held)) { p.interceptor.setOnHold(fn) }

// OnWSOpen registers a callback invoked once a WebSocket upgrade completes
// successfully (upstream replied 101) and frame bridging begins.
func (p *Proxy) OnWSOpen(fn func(id int64, host, url string)) {
	p.wsMu.Lock()
	p.onWSOpen = fn
	p.wsMu.Unlock()
}

// OnWSFrame registers a callback invoked for each successfully decoded
// WebSocket frame crossing an open connection, in either direction.
func (p *Proxy) OnWSFrame(fn func(id int64, host, url string, f WSFrame)) {
	p.wsMu.Lock()
	p.onWSFrame = fn
	p.wsMu.Unlock()
}

// OnWSClose registers a callback invoked once a WebSocket connection's
// bridging ends (either side closed or errored).
func (p *Proxy) OnWSClose(fn func(id int64, host, url string)) {
	p.wsMu.Lock()
	p.onWSClose = fn
	p.wsMu.Unlock()
}

func (p *Proxy) emitWSOpen(id int64, host, url string) {
	p.wsMu.RLock()
	fn := p.onWSOpen
	p.wsMu.RUnlock()
	if fn != nil {
		fn(id, host, url)
	}
}

func (p *Proxy) emitWSFrame(id int64, host, url string, f WSFrame) {
	p.wsMu.RLock()
	fn := p.onWSFrame
	p.wsMu.RUnlock()
	if fn != nil {
		fn(id, host, url, f)
	}
}

func (p *Proxy) emitWSClose(id int64, host, url string) {
	p.wsMu.RLock()
	fn := p.onWSClose
	p.wsMu.RUnlock()
	if fn != nil {
		fn(id, host, url)
	}
}

// SetScope restricts interception/recording to hosts for which fn returns
// true. A nil fn (the default) records everything.
func (p *Proxy) SetScope(fn func(host string) bool) {
	p.scopeMu.Lock()
	p.inScope = fn
	p.scopeMu.Unlock()
}

func (p *Proxy) hostInScope(host string) bool {
	p.scopeMu.RLock()
	fn := p.inScope
	p.scopeMu.RUnlock()
	if fn == nil {
		return true
	}
	return fn(host)
}

func (p *Proxy) emit(f *Flow) {
	p.onFlowMu.RLock()
	fn := p.onFlow
	p.onFlowMu.RUnlock()
	if fn != nil {
		fn(f)
	}
}

// Addr returns the address the proxy is (or will be) listening on.
func (p *Proxy) Addr() string { return p.cfg.Addr }

// ServeErr returns the background listener failure, if the server died
// outside a clean Stop.
func (p *Proxy) ServeErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.serveErr
}

// Start binds the listener and serves in a background goroutine. It returns
// once the socket is accepting connections.
func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return errors.New("proxy: already running")
	}
	ln, err := net.Listen("tcp", p.cfg.Addr)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", p.cfg.Addr, err)
	}
	p.listener = ln
	p.cfg.Addr = ln.Addr().String()
	p.server = &http.Server{
		Handler:      http.HandlerFunc(p.handle),
		ReadTimeout:  0, // interception may pause reads indefinitely
		WriteTimeout: 0,
	}
	p.running = true
	p.serveErr = nil
	go func() {
		if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.mu.Lock()
			p.serveErr = err
			p.mu.Unlock()
		}
	}()
	return nil
}

// Stop gracefully shuts the proxy down.
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	srv, ln := p.server, p.listener
	p.running = false
	p.mu.Unlock()
	if srv == nil {
		return nil
	}
	// Release any paused transactions first. A held request blocks inside
	// hold() with its handler goroutine still running, so a graceful
	// Shutdown would otherwise wait on it until ctx expires (or forever, if
	// the caller passed a context without a deadline).
	p.interceptor.SetEnabled(false)
	p.interceptor.SetInterceptResponses(false)
	p.interceptor.ForwardAll()
	err := srv.Shutdown(ctx)
	// Shutdown only closes listeners Serve has picked up. Right after Start,
	// Serve's goroutine may not have run yet, and the socket would stay bound
	// until it does; close it here so the port is free once Stop returns.
	if ln != nil {
		_ = ln.Close()
	}
	return err
}

// handle is the top-level HTTP handler. CONNECT establishes an HTTPS tunnel we
// terminate for inspection; everything else is a plain-HTTP proxy request.
func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleHTTP proxies a plain (non-tunnelled) HTTP request.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if p.serveBuiltinIfTargeted(w, r) {
		return
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	if r.URL.Host == "" {
		r.URL.Host = r.Host
	}
	if isWebSocketUpgrade(r.Header) {
		// A WebSocket handshake is not a request/response transaction: it
		// hijacks the connection and bridges frames for the connection's
		// lifetime, so it bypasses the normal capture/interception pipeline.
		p.handleWebSocketPlain(w, r)
		return
	}
	f := p.roundTrip("http", r.Host, r)
	if f == nil {
		http.Error(w, "dropped by interceptor", http.StatusForbidden)
		return
	}
	if f.Error != "" && f.StatusCode == 0 {
		http.Error(w, f.Error, http.StatusBadGateway)
		return
	}
	writeCapturedResponse(w, f)
}

// tlsHandshakeRecord is the first byte of every TLS connection (a handshake
// record carrying the ClientHello).
const tlsHandshakeRecord = 0x16

// peekedConn reads through r, so bytes already peeked off the connection are
// not lost.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// handleConnect accepts a tunnel and serves the HTTP inside it. Usually that is
// TLS, which is terminated with a generated leaf certificate; but Chromium also
// tunnels plain ws:// through CONNECT, so a tunnel that doesn't open with a TLS
// handshake is served as plaintext HTTP.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer rawConn.Close()

	if _, err := rawConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	br := bufio.NewReader(rawConn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	clientConn := &peekedConn{Conn: rawConn, r: br}
	if first[0] != tlsHandshakeRecord {
		p.serveTunnel(clientConn, r.Host, "http")
		return
	}

	host := hostOnly(r.Host)
	leaf, err := p.ca.CertForName(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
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
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	p.serveTunnel(tlsConn, r.Host, "https")
}

// serveTunnel reads sequential HTTP requests off a tunnel connection (decrypted
// for "https", as-is for "http") and proxies each to the upstream authority,
// writing responses back in order.
func (p *Proxy) serveTunnel(conn net.Conn, authority, scheme string) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return // client closed the tunnel or sent garbage
		}
		req.URL.Scheme = scheme
		req.URL.Host = authority
		if req.Host == "" {
			req.Host = authority
		}

		if isBuiltinAuthority(authority) {
			if err := p.serveBuiltinTunnel(conn, req); err != nil || req.Close {
				return
			}
			continue
		}

		if isWebSocketUpgrade(req.Header) {
			// Bridging takes over the connection for its remaining lifetime;
			// once it returns there is nothing left to read further requests
			// from, so the tunnel's request loop ends here.
			p.handleWebSocketTunnel(conn, br, req, authority, scheme)
			return
		}

		f := p.roundTrip(scheme, authority, req)
		if f == nil {
			return // dropped: tear the tunnel down
		}
		if f.Error != "" && f.StatusCode == 0 {
			writeRawError(conn, f.Error)
			return
		}
		if err := writeCapturedResponseConn(conn, f); err != nil {
			return
		}
		if f.responseClose {
			return
		}
	}
}

// roundTrip captures a request, applies interception, forwards it upstream,
// captures the response, records the Flow, and returns it. A nil return means
// the transaction was dropped by the interceptor.
func (p *Proxy) roundTrip(scheme, authority string, req *http.Request) *Flow {
	start := time.Now()
	host := hostOnly(authority)
	recording := p.hostInScope(host)

	reqBody, reqBodyErr := captureBody(&req.Body)
	reqTruncated := errors.Is(reqBodyErr, errBodyTooLarge)
	LimitAcceptEncoding(req.Header)
	rawReq := requestToRaw(req, reqBody)

	// Match-and-replace on the outbound request.
	if rewritten := p.applyRewrite("request", host, rawReq); !bytes.Equal(rewritten, rawReq) {
		if edited, err := rawToRequest(rewritten, scheme, authority); err == nil {
			req = edited
			reqBody, reqBodyErr = captureBody(&req.Body)
			reqTruncated = errors.Is(reqBodyErr, errBodyTooLarge)
			rawReq = rewritten
		}
	}

	// One ID per transaction: the held request, the held response and the
	// recorded flow must all carry the same number.
	id := nextFlowID()

	// Request-side interception.
	res := p.interceptor.hold(id, DirectionRequest, authority, req.Method, req.URL.String(), rawReq)
	if res.Decision == DecisionDrop {
		return nil
	}
	if res.EditedRaw != nil {
		edited, err := rawToRequest(res.EditedRaw, scheme, authority)
		if err == nil {
			req = edited
			reqBody, reqBodyErr = captureBody(&req.Body)
			reqTruncated = errors.Is(reqBodyErr, errBodyTooLarge)
			rawReq = res.EditedRaw
		}
	}

	f := &Flow{
		ID:      id,
		Scheme:  scheme,
		Method:  req.Method,
		Host:    authority,
		Path:    req.URL.RequestURI(),
		URL:     scheme + "://" + authority + req.URL.RequestURI(),
		Started: start,
		Request: Message{
			Raw: rawReq, Headers: req.Header.Clone(), Body: reqBody,
			ContentLength: req.ContentLength, Truncated: reqTruncated,
		},
	}
	if reqBodyErr != nil && !reqTruncated {
		// A genuine read failure, unlike the size cap, may leave the body
		// incomplete. Keep it for the scanner's error skip.
		f.Error = "request body: " + reqBodyErr.Error()
	}

	outReq := prepareOutbound(req)
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if f.Error != "" {
			f.Error += "; transport: " + err.Error()
		} else {
			f.Error = err.Error()
		}
		f.Duration = time.Since(start).Milliseconds()
		if recording {
			p.emit(f)
		}
		return f
	}

	respBody, respBodyErr := captureBody(&resp.Body)
	respTruncated := errors.Is(respBodyErr, errBodyTooLarge)
	if respBodyErr != nil && !respTruncated && f.Error == "" {
		f.Error = "response body: " + respBodyErr.Error()
	}
	rawResp := responseToRaw(resp, respBody)

	// Match-and-replace on the inbound response.
	if rewritten := p.applyRewrite("response", host, rawResp); !bytes.Equal(rewritten, rawResp) {
		if edited, perr := rawToResponse(rewritten, outReq); perr == nil {
			eb, cerr := captureBody(&edited.Body)
			respTruncated = errors.Is(cerr, errBodyTooLarge)
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			resp, respBody = edited, eb
			if cerr != nil && !respTruncated && f.Error == "" {
				f.Error = "response body: " + cerr.Error()
			}
			rawResp = rewritten
		}
	}

	// Response-side interception.
	res = p.interceptor.hold(f.ID, DirectionResponse, authority, req.Method, f.URL, rawResp)
	if res.Decision == DecisionDrop {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	if res.EditedRaw != nil {
		if edited, perr := rawToResponse(res.EditedRaw, outReq); perr == nil {
			eb, cerr := captureBody(&edited.Body)
			respTruncated = errors.Is(cerr, errBodyTooLarge)
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			resp, respBody = edited, eb
			if cerr != nil && !respTruncated && f.Error == "" {
				f.Error = "response body: " + cerr.Error()
			}
			rawResp = res.EditedRaw
		}
	}

	f.StatusCode = resp.StatusCode
	f.responseClose = resp.Close
	f.responseStream = resp.Body
	f.responseProto = resp.Proto
	f.responseStatus = resp.Status
	f.Response = Message{
		Raw: rawResp, Headers: resp.Header.Clone(), Body: respBody,
		ContentLength: resp.ContentLength, Truncated: respTruncated,
	}
	f.Duration = time.Since(start).Milliseconds()

	if recording {
		p.emit(f)
	}
	return f
}

// prepareOutbound clones the inbound request into one suitable for the
// upstream transport: absolute URL, live body reader, hop-by-hop headers
// removed. captureBody has already replaced req.Body with a reader that
// replays the complete payload, so the declared Content-Length is kept intact
// and large bodies are forwarded in full rather than as the stored prefix.
func prepareOutbound(req *http.Request) *http.Request {
	out := req.Clone(context.Background())
	out.RequestURI = ""
	out.Body = req.Body
	out.ContentLength = req.ContentLength
	stripHopByHop(out.Header)
	return out
}

func hostOnly(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return authority
}
