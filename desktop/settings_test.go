package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/rules"
)

func TestSettingsOutlastTheApp(t *testing.T) {
	dir := t.TempDir()
	a, _ := newTestApp(t, dir)
	if err := a.loadSettings(); err != nil {
		t.Fatalf("nothing saved yet: %v", err)
	}
	st, err := a.StartProxy("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rule := rules.Rule{Name: "UA", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Match: "User-Agent: .*", Replace: "User-Agent: kanca"}
	if err := a.SetRules([]rules.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{"https://shop.test/x"}})
	if _, err := a.SetPassthrough([]string{"bank.test", "not a host"}); err == nil || len(a.GetPassthrough()) != 0 {
		t.Fatalf("a bad entry was taken: %v, %v", a.GetPassthrough(), err)
	}
	if got, err := a.SetPassthrough([]string{"*.bank.test", "bank.test:443"}); err != nil || !slices.Equal(got, []string{"*.bank.test", "bank.test"}) {
		t.Fatalf("passthrough = %q", got)
	}
	a.SetIntercept(InterceptOptions{Enabled: true, Responses: true, OnlyTargets: true})

	b, _ := newTestApp(t, dir)
	if err := b.loadSettings(); err != nil {
		t.Fatal(err)
	}
	if got := b.GetStatus().Addr; got != st.Addr {
		t.Errorf("address = %s, want %s", got, st.Addr)
	}
	if got := b.GetRules(); !reflect.DeepEqual(got, a.GetRules()) || len(got) != 1 {
		t.Errorf("rules = %+v", got)
	}
	if got := b.GetScope(); !got.Enabled || !slices.Equal(got.Hosts, []string{"shop.test"}) {
		t.Errorf("scope = %+v", got)
	}
	if got := b.GetPassthrough(); len(got) != 2 {
		t.Errorf("passthrough = %q", got)
	}
	if got := b.interceptOptions(); got != (InterceptOptions{Responses: true, OnlyTargets: true}) {
		t.Errorf("intercept = %+v: its options are kept, but it starts off", got)
	}

	info, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("settings.json: %v, %v", info, err)
	}
}

// Opening the proxy to the network is meant for the network of the day.
func TestMobileAccessEndsWithTheApp(t *testing.T) {
	dir := t.TempDir()
	a, _ := newTestApp(t, dir)
	if _, err := a.StartProxy(""); err != nil {
		t.Fatal(err)
	}
	st, err := a.SetMobileAccess(true)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(st.Addr)
	b, _ := newTestApp(t, dir)
	if err := b.loadSettings(); err != nil {
		t.Fatal(err)
	}
	if got := b.GetStatus().Addr; got != "127.0.0.1:"+port {
		t.Fatalf("the next start would listen on %s", got)
	}
}

func TestDamagedSettingsDontStopTheApp(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"targets": ["a.test"`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := newTestApp(t, dir)
	if err := a.loadSettings(); err == nil {
		t.Error("the damage went unnoticed")
	}
	a.AddTarget("b.test")
	data, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	var s settings
	if err := json.Unmarshal(data, &s); err != nil || !slices.Equal(s.Targets, []string{"b.test"}) {
		t.Fatalf("settings.json = %s (%v)", data, err)
	}
}

func TestBadAddressesAreExplained(t *testing.T) {
	a, _ := newTestApp(t, "")
	for _, addr := range []string{"8080", "127.0.0.1", "127.0.0.1:http:1"} {
		if _, err := a.StartProxy(addr); err == nil || !strings.Contains(err.Error(), "127.0.0.1:8080") {
			t.Errorf("%q: %v", addr, err)
		}
	}
	for _, c := range [][2]string{{"127.0.0.1", "127.0.0.1"}, {"127.0.0.1", "0.0.0.0"}, {"0.0.0.0", "127.0.0.1"}} {
		l, err := net.Listen("tcp", c[0]+":0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(l.Addr().String())
		if _, err := a.StartProxy(c[1] + ":" + port); err == nil || !strings.Contains(err.Error(), "another program") {
			t.Errorf("starting on %s while the port is taken on %s: %v", c[1], c[0], err)
		}
		l.Close()
	}
	if a.GetStatus().Running {
		t.Error("the proxy isn't running")
	}
}
