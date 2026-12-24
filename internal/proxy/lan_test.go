package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/cert"
)

// fakeInterfaces makes the machine look like it has the given addresses.
func fakeInterfaces(t *testing.T, cidrs ...string) {
	t.Helper()
	var addrs []net.Addr
	for _, c := range cidrs {
		ip, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		ipnet.IP = ip
		addrs = append(addrs, ipnet)
	}
	orig := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, nil }
	t.Cleanup(func() { interfaceAddrs = orig })
}

func TestIsWildcard(t *testing.T) {
	for addr, want := range map[string]bool{
		"0.0.0.0:8080":      true,
		"[::]:8080":         true,
		":8080":             true,
		"127.0.0.1:8080":    false,
		"192.168.1.20:8080": false,
		"localhost:8080":    false,
	} {
		if got := IsWildcard(addr); got != want {
			t.Errorf("IsWildcard(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestLANAddrsPrefersWiFiRanges(t *testing.T) {
	fakeInterfaces(t, "127.0.0.1/8", "172.17.0.1/16", "10.8.0.4/24", "192.168.1.20/24", "8.8.4.4/32", "fe80::1/64", "192.168.1.20/24")
	got := LANAddrs()
	want := []string{"192.168.1.20", "10.8.0.4", "172.17.0.1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("LANAddrs = %v, want %v (private IPv4 only, deduplicated, Wi-Fi ranges first)", got, want)
	}
}

// wildcardProxy starts a proxy on every interface, as "Phones and tablets"
// does, and returns the port it got.
func wildcardProxy(t *testing.T) (*Proxy, string) {
	t.Helper()
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{Addr: "0.0.0.0:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	})
	_, port, _ := net.SplitHostPort(p.Addr())
	return p, port
}

// directGetHost asks the listener for path with a chosen Host header, as a phone
// that opened http://<lan-ip>:<port>/ would.
func directGetHost(t *testing.T, port, host string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/", nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestPhoneOpensSetupPageOnLANAddress(t *testing.T) {
	fakeInterfaces(t, "127.0.0.1/8", "192.168.77.5/24")
	_, port := wildcardProxy(t)

	code, body := directGetHost(t, port, "192.168.77.5:"+port)
	if code != http.StatusOK {
		t.Fatalf("a direct request naming the machine's LAN address got %d", code)
	}
	for _, want := range []string{
		"Phones and tablets",
		"<code>192.168.77.5:" + port + "</code>", // where to connect
		"Point your browser's HTTP and HTTPS proxy at <code>192.168.77.5:" + port, // not 0.0.0.0
		"<svg",                   // the QR code
		"pin their certificates", // the honest limit
	} {
		if !strings.Contains(body, want) {
			t.Errorf("setup page lacks %q", want)
		}
	}
}

func TestWildcardStillRefusesForeignHosts(t *testing.T) {
	fakeInterfaces(t, "127.0.0.1/8", "192.168.77.5/24")
	_, port := wildcardProxy(t)
	for _, host := range []string{"evil.example:" + port, "192.168.77.99:" + port, "8.8.8.8:" + port} {
		if code, _ := directGetHost(t, port, host); code != http.StatusBadRequest {
			t.Errorf("Host %q: status %d, want 400 (only the machine's own addresses are served)", host, code)
		}
	}
}

func TestLoopbackPageExplainsHowToAllowPhones(t *testing.T) {
	ca, _ := cert.NewEphemeralAuthority()
	p, _ := New(Config{Addr: "127.0.0.1:8080", CA: ca})
	page := p.builtinPage(false, "127.0.0.1:8080")
	if !strings.Contains(page, "only accepts connections from this computer") || !strings.Contains(page, "-addr 0.0.0.0:8080") {
		t.Fatal("a loopback-only proxy should say how to let phones connect")
	}
	if strings.Contains(page, "<svg xmlns") {
		t.Fatal("no QR code when phones can't connect")
	}
}

// macOS and Windows would let two programs share these, and send what comes from
// this computer to one of them.
func TestStartRefusesAPortThatIsAnswered(t *testing.T) {
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"127.0.0.1", "127.0.0.1"}, {"127.0.0.1", "0.0.0.0"}, {"0.0.0.0", "127.0.0.1"}, {"0.0.0.0", "localhost"}} {
		other, err := net.Listen("tcp", c[0]+":0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(other.Addr().String())
		addr := net.JoinHostPort(c[1], port)
		p, _ := New(Config{Addr: addr, CA: ca})
		if err := p.Start(); !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.Errno(10048)) {
			t.Errorf("starting on %s next to %s: %v", c[1], c[0], err)
		}
		_ = p.Stop(context.Background())
		other.Close()
		// Once the other program is gone, so is the obstacle.
		if err := p.Start(); err != nil {
			t.Errorf("starting on a free port: %v", err)
		}
		_ = p.Stop(context.Background())
	}
}

// A stopped proxy must have released its port by the time Stop returns, even
// right after Start, so it can be started again on another address at once.
func TestStopReleasesPortImmediately(t *testing.T) {
	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		p, _ := New(Config{Addr: "127.0.0.1:0", CA: ca})
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		if err := p.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Listening on the port again would tell as well, unless another program
		// is given it in between.
		if err := p.listener.(*net.TCPListener).SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("round %d: %s is still open after Stop (%v)", i, p.Addr(), err)
		}
	}
}
