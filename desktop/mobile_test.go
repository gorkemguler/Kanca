package main

import (
	"net"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/cert"
	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/scanner"
)

func proxyApp(t *testing.T, addr string) *App {
	t.Helper()
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	a := &App{ca: ca, store: history.New(0), rules: rules.NewSet(), scanner: scanner.New(), ws: newWSStore(), addr: addr}
	t.Cleanup(func() { _ = a.StopProxy() })
	return a
}

func TestMobileAccessWhileStopped(t *testing.T) {
	a := proxyApp(t, "127.0.0.1:8080")
	if a.GetMobileSetup().Allowed {
		t.Fatal("loopback only by default")
	}
	st, err := a.SetMobileAccess(true)
	if err != nil {
		t.Fatal(err)
	}
	if st.Running || st.Addr != "0.0.0.0:8080" {
		t.Fatalf("status = %+v, want stopped on 0.0.0.0:8080 (same port)", st)
	}
	if !a.GetMobileSetup().Allowed {
		t.Fatal("phones should be allowed after SetMobileAccess(true)")
	}
	if st, _ := a.SetMobileAccess(false); st.Addr != "127.0.0.1:8080" {
		t.Fatalf("turning it off should return to loopback, got %s", st.Addr)
	}
}

func TestMobileAccessRestartsRunningProxyOnSamePort(t *testing.T) {
	a := proxyApp(t, "127.0.0.1:0")
	st, err := a.StartProxy("")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(st.Addr)

	st, err = a.SetMobileAccess(true)
	if err != nil {
		t.Fatal(err)
	}
	// On a dual-stack machine Go answers 0.0.0.0 with a [::] socket, so check
	// for any wildcard address on the same port.
	_, gotPort, _ := net.SplitHostPort(st.Addr)
	if !st.Running || !proxy.IsWildcard(st.Addr) || gotPort != port {
		t.Fatalf("status = %+v, want running on every interface, port %s", st, port)
	}
	ms := a.GetMobileSetup()
	if !ms.Allowed || !ms.Running {
		t.Fatalf("setup = %+v, want allowed and running", ms)
	}
	for _, hp := range ms.Addrs {
		if !strings.HasSuffix(hp, ":"+port) {
			t.Errorf("address %q should carry the proxy's port %s", hp, port)
		}
	}
	if len(ms.Addrs) > 0 && (ms.URL != "http://"+ms.Addrs[0]+"/" || !strings.HasPrefix(ms.QR, "<svg")) {
		t.Errorf("setup = %+v, want a URL and QR code for the first address", ms)
	}

	st, err = a.SetMobileAccess(false)
	if err != nil || !st.Running || st.Addr != "127.0.0.1:"+port {
		t.Fatalf("back to loopback: %+v, %v", st, err)
	}
}

func TestMobileAccessFallsBackWhenPortIsTaken(t *testing.T) {
	a := proxyApp(t, "127.0.0.1:0")
	st, err := a.StartProxy("")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(st.Addr)
	// Another program takes the port in a way that leaves 127.0.0.1 to go back
	// to: on every interface, or where the system won't have that, as on Linux,
	// on another loopback address.
	blocker, err := net.Listen("tcp", "0.0.0.0:"+port)
	if err != nil {
		blocker, err = net.Listen("tcp", "127.0.0.2:"+port)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	if _, err := a.SetMobileAccess(true); err == nil {
		t.Fatal("binding a taken port should fail")
	}
	if got := a.GetStatus(); !got.Running || got.Addr != st.Addr {
		t.Fatalf("after a failed switch Kanca should run where it was (%s), got %+v", st.Addr, got)
	}
}
