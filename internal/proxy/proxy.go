// Package proxy implements Kanca's intercepting HTTP/HTTPS proxy. Clients
// configure it as their system/browser proxy; it records every transaction as
// a Flow, optionally pausing traffic for inspection and editing, then forwards
// it to the intended upstream server.
//
// Intended for authorised web-application security testing against systems the
// operator owns or has permission to assess.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"syscall"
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
	// InsecureUpstream disables verification of upstream server certificates.
	// Enabled by default because the operator is deliberately inspecting
	// traffic and target environments frequently use self-signed certs.
	InsecureUpstream bool
	// SharePort lets Start listen on a port that another program already
	// answers on, where the system allows it. Clients on this computer then
	// reach only one of the two.
	SharePort bool
}

// Proxy is a running (or runnable) intercepting proxy instance.
type Proxy struct {
	cfg         Config
	ca          *cert.Authority
	interceptor *Interceptor
	dialer      *net.Dialer
	upstreamTLS *tls.Config
	// transport and lanTransport carry plain-HTTP requests, from this computer
	// and from other devices. CONNECT tunnels have transports of their own.
	transport    *http.Transport
	lanTransport *http.Transport

	mu       sync.Mutex
	listener net.Listener
	running  bool
	conns    map[*clientConn]struct{}
	// drained is closed when the last client connection ends after Stop.
	drained chan struct{}
	// ctx ends everything still in progress when Stop runs out of patience.
	ctx    context.Context
	cancel context.CancelFunc
	// serveErr holds the background listener failure, if any. Read it via
	// ServeErr().
	serveErr error

	// hooks guards the optional callbacks below; a nil one is a no-op.
	hooks sync.RWMutex
	// onFlow is called for every transaction; see OnFlow.
	onFlow func(*Flow)
	// inScope limits which hosts are recorded.
	inScope func(host string) bool
	// rewrite changes the raw bytes of a request ("request") or response
	// ("response") on their way through; rewrites says whether it might.
	rewrite  func(phase, host string, raw []byte) []byte
	rewrites func(phase, host string) bool
	// passthrough picks the hosts whose TLS is left alone.
	passthrough func(host string) bool
	allowLocal  func(host string) bool
	onWSOpen    func(id int64, host, url string)
	onWSFrame   func(id int64, host, url string, f WSFrame)
	onWSClose   func(id int64, host, url string)

	// remoteClient tells other devices from this computer; tests replace it.
	remoteClient func(net.Conn) bool

	// distrusted remembers when a host's refused handshake was last recorded.
	distrustMu sync.Mutex
	distrusted map[string]time.Time
}

// New constructs a Proxy. cfg.CA is required.
func New(cfg Config) (*Proxy, error) {
	if cfg.CA == nil {
		return nil, errors.New("proxy: Config.CA is required")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	p := &Proxy{
		cfg:         cfg,
		ca:          cfg.CA,
		interceptor: newInterceptor(),
		dialer:      newDialer(),
		upstreamTLS: upstreamTLS(cfg.InsecureUpstream),
		conns:       make(map[*clientConn]struct{}),
		distrusted:  make(map[string]time.Time),

		remoteClient: isRemote,
	}
	p.transport = p.newTransport(false)
	p.lanTransport = p.newTransport(true)
	return p, nil
}

// Interceptor exposes the interception controller for the UI layer.
func (p *Proxy) Interceptor() *Interceptor { return p.interceptor }

// SetRewriter installs a match-and-replace hook applied to the raw bytes of
// each request (phase "request") and response (phase "response") before they
// go on the wire. Compressed responses reach it unpacked. Pass nil to disable
// rewriting.
func (p *Proxy) SetRewriter(fn func(phase, host string, raw []byte) []byte) {
	p.hooks.Lock()
	p.rewrite = fn
	p.hooks.Unlock()
}

// SetRewriteFilter says which messages the rewriter may change. A response has
// to arrive in full before it can be rewritten, so without a filter none of
// them can be passed on as they arrive.
func (p *Proxy) SetRewriteFilter(fn func(phase, host string) bool) {
	p.hooks.Lock()
	p.rewrites = fn
	p.hooks.Unlock()
}

// rewriter returns the hook to run on a message, or nil if none applies.
func (p *Proxy) rewriter(dir Direction, host string) func(raw []byte) []byte {
	p.hooks.RLock()
	rewrite, applies := p.rewrite, p.rewrites
	p.hooks.RUnlock()
	if rewrite == nil || applies != nil && !applies(string(dir), host) {
		return nil
	}
	return func(raw []byte) []byte { return rewrite(string(dir), host, raw) }
}

// SetPassthrough leaves the TLS of the hosts fn accepts alone: their tunnels
// are connected through as they are, neither decrypted nor recorded. Apps that
// pin their certificates only work that way.
func (p *Proxy) SetPassthrough(fn func(host string) bool) {
	p.hooks.Lock()
	p.passthrough = fn
	p.hooks.Unlock()
}

func (p *Proxy) passes(host string) bool {
	p.hooks.RLock()
	fn := p.passthrough
	p.hooks.RUnlock()
	return fn != nil && fn(host)
}

// OnFlow registers a callback invoked for every completed transaction. One
// that takes long is also reported while it runs, with InProgress set and the
// same ID.
func (p *Proxy) OnFlow(fn func(*Flow)) {
	p.hooks.Lock()
	p.onFlow = fn
	p.hooks.Unlock()
}

// OnHold registers a callback invoked whenever a transaction is paused by the
// interceptor and awaits a decision.
func (p *Proxy) OnHold(fn func(*Held)) { p.interceptor.setOnHold(fn) }

// OnRelease registers a callback invoked when a held transaction leaves the
// queue: it was decided on, or its client gave up waiting.
func (p *Proxy) OnRelease(fn func(id int64)) { p.interceptor.setOnRelease(fn) }

// OnWSOpen registers a callback invoked once a WebSocket upgrade completes
// successfully (upstream replied 101) and frame bridging begins. id is that of
// the handshake's Flow.
func (p *Proxy) OnWSOpen(fn func(id int64, host, url string)) {
	p.hooks.Lock()
	p.onWSOpen = fn
	p.hooks.Unlock()
}

// OnWSFrame registers a callback invoked for each successfully decoded
// WebSocket frame crossing an open connection, in either direction.
func (p *Proxy) OnWSFrame(fn func(id int64, host, url string, f WSFrame)) {
	p.hooks.Lock()
	p.onWSFrame = fn
	p.hooks.Unlock()
}

// OnWSClose registers a callback invoked once a WebSocket connection's
// bridging ends (either side closed or errored).
func (p *Proxy) OnWSClose(fn func(id int64, host, url string)) {
	p.hooks.Lock()
	p.onWSClose = fn
	p.hooks.Unlock()
}

func (p *Proxy) emitWSOpen(id int64, host, url string) {
	p.hooks.RLock()
	fn := p.onWSOpen
	p.hooks.RUnlock()
	if fn != nil {
		fn(id, host, url)
	}
}

func (p *Proxy) emitWSFrame(id int64, host, url string, f WSFrame) {
	p.hooks.RLock()
	fn := p.onWSFrame
	p.hooks.RUnlock()
	if fn != nil {
		fn(id, host, url, f)
	}
}

func (p *Proxy) emitWSClose(id int64, host, url string) {
	p.hooks.RLock()
	fn := p.onWSClose
	p.hooks.RUnlock()
	if fn != nil {
		fn(id, host, url)
	}
}

// SetScope restricts recording to hosts for which fn returns true. A nil fn
// (the default) records everything.
func (p *Proxy) SetScope(fn func(host string) bool) {
	p.hooks.Lock()
	p.inScope = fn
	p.hooks.Unlock()
}

func (p *Proxy) hostInScope(host string) bool {
	p.hooks.RLock()
	fn := p.inScope
	p.hooks.RUnlock()
	return fn == nil || fn(host)
}

func (p *Proxy) emit(f *Flow) {
	p.hooks.RLock()
	fn := p.onFlow
	p.hooks.RUnlock()
	if fn != nil {
		fn(f)
	}
}

// Addr returns the address the proxy is (or will be) listening on.
func (p *Proxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.Addr
}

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
	if !p.cfg.SharePort && answered(p.cfg.Addr) {
		return fmt.Errorf("proxy: listen %s: %w", p.cfg.Addr, syscall.EADDRINUSE)
	}
	ln, err := net.Listen("tcp", p.cfg.Addr)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", p.cfg.Addr, err)
	}
	p.listener = ln
	p.cfg.Addr = ln.Addr().String()
	p.running = true
	p.serveErr = nil
	p.ctx, p.cancel = context.WithCancel(context.Background())
	go p.accept(ln)
	return nil
}

// accept serves connections until the listener closes. Other errors, such as
// running out of file descriptors, pass once connections end.
func (p *Proxy) accept(ln net.Listener) {
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err == nil {
			delay = 0
			go p.serveConn(conn)
			continue
		}
		if errors.Is(err, net.ErrClosed) || delay >= 10*time.Second {
			p.mu.Lock()
			if p.running && p.listener == ln {
				p.serveErr = err
			}
			p.mu.Unlock()
			return
		}
		delay = max(5*time.Millisecond, 2*delay)
		time.Sleep(delay)
	}
}

// clientConn is a connection from a client, tracked so Stop can end it.
type clientConn struct {
	net.Conn
	// idle reports that nothing would be lost by closing it: no request is
	// being served, or it carries a stream that doesn't end by itself.
	idle bool
}

// track registers a connection, or returns nil if the proxy is stopped.
func (p *Proxy) track(conn net.Conn) *clientConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return nil
	}
	c := &clientConn{Conn: conn, idle: true}
	p.conns[c] = struct{}{}
	return c
}

func (p *Proxy) untrack(c *clientConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.conns, c)
	if len(p.conns) == 0 && p.drained != nil {
		close(p.drained)
		p.drained = nil
	}
}

// setIdle notes whether c may be closed at any time. It reports false if the
// proxy has been stopped and c should end.
func (p *Proxy) setIdle(c *clientConn, idle bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.idle = idle
	return p.running
}

func (p *Proxy) serveConn(conn net.Conn) {
	defer conn.Close()
	c := p.track(conn)
	if c == nil {
		return
	}
	defer p.untrack(c)
	defer func() {
		// As in net/http, a bug must not take the whole app down with it.
		if r := recover(); r != nil {
			log.Printf("proxy: panic serving %s: %v\n%s", conn.RemoteAddr(), r, debug.Stack())
		}
	}()
	s := newSession(p, c, conn)
	s.remote = p.remoteClient(conn)
	s.transport = p.transport
	if s.remote {
		s.transport = p.lanTransport
	}
	s.serve()
}

// stopGrace is how long Stop waits for responses on their way to clients when
// its context sets no deadline.
const stopGrace = 3 * time.Second

// Stop shuts the proxy down: the port is released and held requests are let
// through at once, responses under way get until ctx ends (at most stopGrace
// if it has no deadline), and then every connection is closed, CONNECT tunnels
// included, so nothing is relayed or recorded after it returns.
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}
	p.running = false
	ln, cancel := p.listener, p.cancel
	defer cancel()
	var drained chan struct{}
	if len(p.conns) > 0 {
		drained = make(chan struct{})
		p.drained = drained
	}
	for c := range p.conns {
		if c.idle {
			_ = c.Close()
		}
	}
	p.mu.Unlock()

	err := ln.Close()
	// A held request would keep its connection busy until someone decided.
	p.interceptor.SetEnabled(false)
	p.interceptor.SetInterceptResponses(false)
	p.interceptor.ForwardAll()

	if drained != nil {
		if _, ok := ctx.Deadline(); !ok {
			var done context.CancelFunc
			ctx, done = context.WithTimeout(ctx, stopGrace)
			defer done()
		}
		select {
		case <-drained:
		case <-ctx.Done():
			cancel()
			p.mu.Lock()
			for c := range p.conns {
				_ = c.Close()
			}
			p.mu.Unlock()
			select {
			case <-drained:
			case <-time.After(time.Second): // stuck in a callback
			}
		}
	}
	p.transport.CloseIdleConnections()
	p.lanTransport.CloseIdleConnections()
	return err
}

func hostOnly(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return authority
}
