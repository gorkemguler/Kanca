package main

import (
	"net"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/qr"
)

// MobileSetup tells the UI how a phone or tablet on the network reaches Kanca.
type MobileSetup struct {
	// Allowed is true when the proxy listens on every interface, so devices
	// on the network can use it.
	Allowed bool `json:"allowed"`
	Running bool `json:"running"`
	// Addrs are host:port values to enter as the phone's proxy, most likely
	// first. Empty when this computer has no private network address.
	Addrs []string `json:"addrs"`
	// URL opens Kanca's setup page from the phone, and QR is an SVG QR code
	// of it to scan with the phone's camera.
	URL string `json:"url,omitempty"`
	QR  string `json:"qr,omitempty"`
}

// GetMobileSetup reports whether phones can connect and where.
func (a *App) GetMobileSetup() MobileSetup {
	a.mu.Lock()
	addr, running := a.addr, a.running
	a.mu.Unlock()

	ms := MobileSetup{Allowed: proxy.IsWildcard(addr), Running: running}
	_, port, err := net.SplitHostPort(addr)
	if !ms.Allowed || err != nil {
		return ms
	}
	for _, ip := range proxy.LANAddrs() {
		ms.Addrs = append(ms.Addrs, net.JoinHostPort(ip, port))
	}
	if len(ms.Addrs) > 0 {
		ms.URL = "http://" + ms.Addrs[0] + "/"
		ms.QR, _ = qr.SVG(ms.URL, 4)
	}
	return ms
}

// SetMobileAccess lets devices on the network use the proxy (allow: listen on
// every interface) or keeps it to this computer (loopback only), keeping the
// port. A running proxy is restarted on the new address; if that fails, it is
// started again where it was, so Kanca isn't left stopped. Listeners get a
// proxy:status event either way.
func (a *App) SetMobileAccess(allow bool) (ProxyStatus, error) {
	a.mu.Lock()
	prev, running := a.addr, a.running
	a.mu.Unlock()

	_, port, err := net.SplitHostPort(prev)
	if err != nil {
		port = "8080"
	}
	host := "127.0.0.1"
	if allow {
		host = "0.0.0.0"
	}
	next := net.JoinHostPort(host, port)

	if !running {
		a.mu.Lock()
		a.addr = next
		a.mu.Unlock()
		st := ProxyStatus{Running: false, Addr: next}
		a.emit("proxy:status", st)
		return st, nil
	}
	if err := a.StopProxy(); err != nil {
		return ProxyStatus{}, err
	}
	st, err := a.StartProxy(next)
	if err != nil {
		if back, berr := a.StartProxy(prev); berr == nil {
			a.emit("proxy:status", back)
		}
		return ProxyStatus{}, err
	}
	a.emit("proxy:status", st)
	return st, nil
}
