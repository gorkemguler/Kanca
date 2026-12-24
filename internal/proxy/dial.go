package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// newDialer returns the dialer for upstream connections. Without a timeout, a
// host that never answers would keep the browser waiting for over a minute.
func newDialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
}

// upstreamTLS is the TLS configuration for connections to servers.
func upstreamTLS(insecure bool) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: insecure, //nolint:gosec // deliberate for interception
		MinVersion:         tls.VersionTLS10,
		// Tunnels come and go with the browser's connections; resuming the
		// session saves each new one a full handshake.
		ClientSessionCache: tls.NewLRUClientSessionCache(512),
	}
	for _, c := range tls.CipherSuites() {
		cfg.CipherSuites = append(cfg.CipherSuites, c.ID)
	}
	// Go leaves these out by default, but browsers still offer them, so servers
	// that know nothing newer must stay reachable through Kanca too.
	cfg.CipherSuites = append(cfg.CipherSuites,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA)
	return cfg
}

// newTransport returns a transport for requests from one kind of client: this
// computer's, or another device's (remote). Each CONNECT tunnel gets its own,
// so its requests share a server connection the way they would without Kanca;
// logins bound to the connection (NTLM) depend on that.
func (p *Proxy) newTransport(remote bool) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.dial(ctx, network, addr, remote)
		},
		// Speak HTTP/1.1 to keep flows editable, and relay bodies as they are:
		// left alone, net/http asks for gzip by itself and unpacks the answer.
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig:     p.upstreamTLS,
	}
}

// localOnlyError refuses another device a connection to this computer itself.
type localOnlyError struct{ addr string }

func (e *localOnlyError) Error() string {
	return e.addr + " is only open to this computer. To let other devices reach it through Kanca, add it to the targets"
}

// dial connects to a server. Other devices may use the proxy while it listens
// on every interface, but not to reach what only listens on this computer's
// loopback address: such services rely on nobody else being able to. Checking
// the address that is dialled, after name resolution, covers names that point
// there as well.
func (p *Proxy) dial(ctx context.Context, network, addr string, remote bool) (net.Conn, error) {
	if !remote || p.localAccess(hostOnly(addr)) {
		return p.dialer.DialContext(ctx, network, addr)
	}
	guarded := *p.dialer
	guarded.Control = func(_, address string, _ syscall.RawConn) error {
		if isPrivateToHost(address) {
			return &localOnlyError{addr}
		}
		return nil
	}
	return guarded.DialContext(ctx, network, addr)
}

// isPrivateToHost reports whether an ip:port can only mean this computer or its
// immediate link: loopback, unspecified and link-local addresses, the last of
// which include the metadata service of cloud machines.
func isPrivateToHost(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return true
	}
	ip := ap.Addr().Unmap()
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// SetLocalAccess lets other devices reach the hosts fn accepts even when they
// are only open to this computer. Without it no such host is reachable.
func (p *Proxy) SetLocalAccess(fn func(host string) bool) {
	p.hooks.Lock()
	p.allowLocal = fn
	p.hooks.Unlock()
}

func (p *Proxy) localAccess(host string) bool {
	p.hooks.RLock()
	fn := p.allowLocal
	p.hooks.RUnlock()
	return fn != nil && fn(host)
}

// isRemote reports whether a client connection comes from another device.
func isRemote(conn net.Conn) bool {
	host := hostOnly(conn.RemoteAddr().String())
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return false
	}
	return !isLocalIP(host)
}

// unreachable describes a failed connection for the page the client gets.
func unreachable(authority string, err error) string {
	return fmt.Sprintf("Kanca couldn't get a response from %s: %v", authority, err)
}
