package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorkemguler/kanca/internal/cert"
	"github.com/gorkemguler/kanca/internal/diff"
	"github.com/gorkemguler/kanca/internal/history"
	"github.com/gorkemguler/kanca/internal/mcp"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rawtext"
	"github.com/gorkemguler/kanca/internal/repeater"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/scanner"
	"github.com/gorkemguler/kanca/internal/scope"
	"github.com/gorkemguler/kanca/internal/trust"
	"github.com/gorkemguler/kanca/internal/wordlist"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// appVersion is stamped into exported HAR files and told to AI assistants.
const appVersion = "0.3.3"

// App is the Wails-bound backend. Every exported method is callable from the
// TypeScript frontend; live updates are pushed as Wails events.
type App struct {
	ctx context.Context
	// notify passes an event on to the UI. It is nil as long as there is none.
	notify func(event string, data any)

	// dir holds the certificate authority and the settings. Empty (in tests)
	// means settings aren't saved.
	dir   string
	ca    *cert.Authority
	store *history.Store
	rep   *repeater.Repeater
	// text shows messages in the UI's text boxes and gets their exact bytes
	// back.
	text rawtext.Codec
	// unsaved counts the requests captured since the session was last saved.
	unsaved atomic.Int64
	// session counts how often another project was opened.
	session atomic.Int64
	// quitting is set once the user agreed to quit, askingToQuit while that
	// question is on the screen.
	quitting, askingToQuit atomic.Bool

	mu      sync.Mutex
	proxy   *proxy.Proxy
	running bool
	addr    string

	interceptMu sync.Mutex
	intercept   InterceptOptions

	attackMu sync.Mutex
	run      *attackRun

	scopeMu      sync.Mutex
	scopeEnabled bool // record only target traffic
	scopeHosts   []string
	passHosts    []string

	// runs counts the crawls and site scans, so the UI can tell them apart.
	runs atomic.Int64

	siteScanMu     sync.Mutex
	siteScanCancel context.CancelFunc
	siteScanLast   *SiteScanProgress
	// siteScanStopped is set by StopSiteScan so the done event can tell an
	// explicit stop apart from a clean finish.
	siteScanStopped bool

	spiderMu      sync.Mutex
	spiderCancel  context.CancelFunc
	spiderLast    *SpiderProgress
	spiderStopped bool

	// activeScanMu guards one cancellable single-flow scan per flow ID.
	activeScanMu     sync.Mutex
	activeScanCancel map[int64]*activeScanHandle

	rules     *rules.Set
	scanner   *scanner.Scanner
	ws        *wsStore
	wordlists *wordlist.Store

	settingsMu sync.Mutex

	// AI assistant (MCP) endpoint.
	mcpMu  sync.Mutex
	mcpCfg mcp.Config
	mcpSvc *mcp.Service
	mcpErr string
}

// maxHistoryBytes is how much captured traffic is kept in memory. Beyond it the
// oldest is dropped, and the UI says so.
const maxHistoryBytes = 1 << 30

// NewApp constructs the application backend, loading (or creating) the root CA
// and the settings of the last run.
func NewApp() (*App, error) {
	dir := configDir()
	ca, err := cert.NewAuthority(dir)
	if err != nil {
		return nil, err
	}
	wl, err := wordlist.New(dir)
	if err != nil {
		return nil, err
	}
	a := &App{
		dir:              dir,
		ca:               ca,
		store:            history.New(0),
		rep:              repeater.New(true),
		addr:             "127.0.0.1:8080",
		rules:            rules.NewSet(),
		scanner:          scanner.New(),
		ws:               newWSStore(),
		wordlists:        wl,
		activeScanCancel: map[int64]*activeScanHandle{},
	}
	a.store.LimitBytes(maxHistoryBytes)
	if err := a.loadSettings(); err != nil {
		log.Printf("kanca: settings weren't loaded: %v", err)
	}
	return a, nil
}

// startup is invoked by Wails once the frontend is ready.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.notify = func(event string, data any) { wruntime.EventsEmit(ctx, event, data) }
	a.subscribe()
	a.initMCP()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go a.followSignals(signals, func() { os.Exit(0) })
}

// eventGap is how often the UI hears about new traffic at most.
const eventGap = 100 * time.Millisecond

// subscribe has the scanner and the UI follow what is captured.
func (a *App) subscribe() {
	flows := &batcher[flowEvent]{gap: eventGap, out: a.emitHistory}
	a.store.Subscribe(func(id int64) {
		if f, ok := a.store.Get(id); ok && !f.InProgress {
			a.unsaved.Add(1)
			a.scanner.Queue(f)
		}
		flows.add(flowEvent{id: id})
	})
	a.store.OnEvict(func(ids []int64) {
		for _, id := range ids {
			flows.add(flowEvent{id: id, dropped: true})
		}
	})
	findings := &batcher[scanner.Finding]{gap: eventGap, out: func(fs []scanner.Finding) { a.emit("scanner:findings", fs) }}
	a.scanner.OnFinding(func(f scanner.Finding) { findings.add(f) })
	sessions := &batcher[int64]{gap: eventGap, out: func(ids []int64) {
		slices.Sort(ids)
		a.emit("ws:changed", slices.Compact(ids))
	}}
	a.ws.onChange = func(id int64) { sessions.add(id) }
}

func (a *App) emit(event string, data any) {
	if a.notify != nil {
		a.notify(event, data)
	}
}

// ---- Proxy lifecycle -------------------------------------------------------

// ProxyStatus reports the listener state.
type ProxyStatus struct {
	Running bool   `json:"running"`
	Addr    string `json:"addr"`
}

// GetStatus returns whether the proxy is running and on what address.
func (a *App) GetStatus() ProxyStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return ProxyStatus{Running: a.running, Addr: a.addr}
}

// StartProxy binds and starts the intercepting proxy on addr. The UI hears about
// it as "proxy:status", whoever started it.
func (a *App) StartProxy(addr string) (ProxyStatus, error) {
	st, err := a.startProxy(strings.TrimSpace(addr), false)
	if err == nil {
		a.saveSettings()
		a.emit("proxy:status", st)
	}
	return st, err
}

func (a *App) startProxy(addr string, sharePort bool) (ProxyStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running {
		return ProxyStatus{Running: true, Addr: a.addr}, nil
	}
	if addr == "" {
		addr = a.addr
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return ProxyStatus{}, fmt.Errorf("%q isn't an address to listen on; use one like 127.0.0.1:8080", addr)
	}
	p, err := proxy.New(proxy.Config{Addr: addr, CA: a.ca, InsecureUpstream: true, SharePort: sharePort})
	if err != nil {
		return ProxyStatus{}, err
	}
	p.OnFlow(func(f *proxy.Flow) { a.store.Add(f) })
	p.OnHold(func(*proxy.Held) { a.emit("intercept:changed", nil) })
	p.OnRelease(func(int64) { a.emit("intercept:changed", nil) })
	p.OnWSOpen(a.ws.onOpen)
	p.OnWSFrame(a.ws.onFrame)
	p.OnWSClose(a.ws.onClose)
	p.SetRewriter(func(phase, host string, raw []byte) []byte {
		return a.rules.Apply(rules.Phase(phase), host, raw)
	})
	p.SetRewriteFilter(func(phase, host string) bool { return a.rules.Active(rules.Phase(phase), host) })
	a.applyScope(p)
	a.applyIntercept(p)
	if err := p.Start(); err != nil {
		// 10048 is Windows' own number for it.
		if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) {
			err = fmt.Errorf("another program already uses %s: stop it, or choose another port", addr)
		}
		return ProxyStatus{}, err
	}
	a.proxy = p
	a.running = true
	a.addr = p.Addr()
	return ProxyStatus{Running: true, Addr: a.addr}, nil
}

// StopProxy stops the listener and ends the connections made through it.
func (a *App) StopProxy() error {
	a.mu.Lock()
	p := a.proxy
	a.running = false
	a.proxy = nil
	a.mu.Unlock()
	if p == nil {
		return nil
	}
	err := p.Stop(context.Background())
	a.emit("intercept:changed", nil)
	a.emit("proxy:status", a.GetStatus())
	return err
}

// ---- Certificate authority -------------------------------------------------

// GetRootCAPEM returns the PEM-encoded root certificate for the user to import.
func (a *App) GetRootCAPEM() string { return string(a.ca.RootCertPEM()) }

// ExportRootCA asks where to save the root certificate and writes it there,
// returning the chosen path ("" when the dialog is cancelled). A dialog is
// needed because an app launched from Finder runs with "/" as its working
// directory, where a relative path can't be written.
func (a *App) ExportRootCA() (string, error) {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Save Kanca root certificate",
		DefaultFilename: "kanca-ca.crt",
		Filters:         []wruntime.FileFilter{{DisplayName: "Certificate (*.crt)", Pattern: "*.crt;*.pem"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, os.WriteFile(path, a.ca.RootCertPEM(), 0o644)
}

// TrustStatus says whether this computer trusts the certificates Kanca issues,
// and whether one-click install is available here.
type TrustStatus struct {
	Supported bool `json:"supported"`
	Trusted   bool `json:"trusted"`
}

// GetTrustStatus checks trust with the operating system's own verifier.
func (a *App) GetTrustStatus() TrustStatus {
	return TrustStatus{Supported: trust.Supported(), Trusted: trust.Trusted(a.ca)}
}

// InstallCA adds the root certificate to the login keychain as trusted. macOS
// shows its own authorisation prompt.
func (a *App) InstallCA() (TrustStatus, error) {
	if err := trust.Install(a.ca); err != nil {
		return a.trustChanged(), err
	}
	st := a.trustChanged()
	if !st.Trusted {
		return st, fmt.Errorf("the certificate was added, but the system still doesn't trust it; open Keychain Access, find \"Kanca Root CA\" and set it to Always Trust")
	}
	return st, nil
}

// RemoveCA removes the trust setting and the root certificate from the keychain.
func (a *App) RemoveCA() (TrustStatus, error) {
	err := trust.Remove(a.ca)
	st := a.trustChanged()
	if err == nil && st.Trusted {
		err = fmt.Errorf("removed from your login keychain, but this Mac still trusts Kanca's certificate because it is also installed system-wide: in Keychain Access, open the System keychain and delete \"Kanca Root CA\"")
	}
	return st, err
}

// trustChanged re-checks trust and tells every view, so the trust banner and
// CA / Settings agree.
func (a *App) trustChanged() TrustStatus {
	st := a.GetTrustStatus()
	a.emit("trust:status", st)
	return st
}

// ---- Scope -----------------------------------------------------------------

// ScopeConfig is the frontend-facing target list. Hosts are the targets:
// active scans, site scans and the AI assistant may only test these. Enabled
// additionally limits recording to them; otherwise everything is recorded.
type ScopeConfig struct {
	Enabled bool     `json:"enabled"`
	Hosts   []string `json:"hosts"`
}

// GetScope returns the current scope configuration.
func (a *App) GetScope() ScopeConfig {
	a.scopeMu.Lock()
	defer a.scopeMu.Unlock()
	return ScopeConfig{Enabled: a.scopeEnabled, Hosts: append([]string{}, a.scopeHosts...)}
}

// SetScope sets the targets and whether only their traffic is recorded (the
// rest is still proxied). Patterns match a host exactly, as a parent domain
// ("example.com" covers "api.example.com"), or via a "*." wildcard; URLs and
// host:port are reduced to the host.
func (a *App) SetScope(cfg ScopeConfig) {
	a.scopeMu.Lock()
	a.scopeEnabled = cfg.Enabled
	a.scopeHosts = scope.Normalize(cfg.Hosts)
	a.scopeMu.Unlock()
	a.withProxy(func(p *proxy.Proxy) {
		a.applyScope(p)
		a.applyIntercept(p)
	})
	a.saveSettings()
	a.emit("scope:changed", a.GetScope())
}

// AddTarget adds host (a host, host:port or URL) to the targets.
func (a *App) AddTarget(host string) (ScopeConfig, error) {
	target, err := scope.Parse(host)
	if err != nil {
		return a.GetScope(), err
	}
	cfg := a.GetScope()
	cfg.Hosts = append(cfg.Hosts, target)
	a.SetScope(cfg)
	return a.GetScope(), nil
}

// GetPassthrough returns the hosts whose HTTPS connections Kanca leaves alone.
func (a *App) GetPassthrough() []string {
	a.scopeMu.Lock()
	defer a.scopeMu.Unlock()
	return append([]string{}, a.passHosts...)
}

// SetPassthrough sets the hosts whose HTTPS connections are passed on without
// being decrypted or recorded, for apps that accept only their own
// certificates. It takes the same patterns as targets, and returns the list as
// Kanca understood it.
func (a *App) SetPassthrough(hosts []string) ([]string, error) {
	hosts, err := scope.ParseAll(hosts)
	if err != nil {
		return a.GetPassthrough(), err
	}
	a.scopeMu.Lock()
	a.passHosts = hosts
	a.scopeMu.Unlock()
	a.withProxy(a.applyScope)
	a.saveSettings()
	list := a.GetPassthrough()
	a.emit("passthrough:changed", list)
	return list, nil
}

// applyScope tells the proxy what depends on the lists of hosts.
func (a *App) applyScope(p *proxy.Proxy) {
	p.SetScope(a.recordMatcher())
	p.SetPassthrough(scope.Matcher(a.GetPassthrough()))
	// Other devices may reach servers on this computer only to test them.
	p.SetLocalAccess(a.targetMatcher())
}

// recordMatcher is the proxy's recording filter, or nil to record everything.
func (a *App) recordMatcher() func(host string) bool {
	if cfg := a.GetScope(); cfg.Enabled {
		return scope.Matcher(cfg.Hosts)
	}
	return nil
}

// targetMatcher reports which hosts may be tested, or nil when no targets are
// set (then nothing may be).
func (a *App) targetMatcher() func(host string) bool {
	return scope.Matcher(a.GetScope().Hosts)
}

// checkTarget explains that a host has to be added to the targets first.
func (a *App) checkTarget(authority string) error {
	if m := a.targetMatcher(); m != nil && m(hostOnlyApp(authority)) {
		return nil
	}
	return fmt.Errorf("%s is not one of your targets; add it in the Scanner tab to scan it", hostOnlyApp(authority))
}

// hostOnlyApp strips a port from an authority for scope matching.
func hostOnlyApp(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}

// ---- Match & replace rules -------------------------------------------------

// GetRules returns the current match-and-replace rules.
func (a *App) GetRules() []rules.Rule { return a.rules.List() }

// SetRules replaces the rule set. Invalid regexps are rejected as a whole.
func (a *App) SetRules(in []rules.Rule) error {
	if err := a.rules.Replace(in); err != nil {
		return err
	}
	a.saveSettings()
	return nil
}

// ---- Wordlists --------------------------------------------------------------

// ListWordlists returns every payload list, built-in and saved, for the
// Intruder payload editor.
func (a *App) ListWordlists() []wordlist.Entry { return a.wordlists.List() }

// GetWordlist returns a list's lines by name.
func (a *App) GetWordlist(name string) ([]string, error) {
	lines, ok := a.wordlists.Get(name)
	if !ok {
		return nil, fmt.Errorf("wordlist %q not found", name)
	}
	return lines, nil
}

// SaveWordlist stores a named list, replacing a saved one of the same name, and
// returns the refreshed list of wordlists.
func (a *App) SaveWordlist(name string, lines []string) ([]wordlist.Entry, error) {
	if err := a.wordlists.Save(name, lines); err != nil {
		return nil, err
	}
	return a.wordlists.List(), nil
}

// DeleteWordlist removes a saved list (built-ins stay) and returns the
// refreshed list of wordlists.
func (a *App) DeleteWordlist(name string) ([]wordlist.Entry, error) {
	if err := a.wordlists.Delete(name); err != nil {
		return nil, err
	}
	return a.wordlists.List(), nil
}

// ---- Diff -------------------------------------------------------------------

// maxDiffInputBytes caps each side of a UI diff so a huge response cannot
// stall the desktop thread (diff.Lines caps the comparison itself too).
const maxDiffInputBytes = 2 << 20

// DiffText returns a line-oriented diff of two texts (e.g. two repeater
// responses), for side-by-side comparison in the UI.
func (a *App) DiffText(before, after string) diff.Result {
	return diff.Lines(
		diff.CapInput(before, maxDiffInputBytes),
		diff.CapInput(after, maxDiffInputBytes),
	)
}

// ---- helpers ---------------------------------------------------------------

func (a *App) withProxy(fn func(*proxy.Proxy)) {
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p != nil {
		fn(p)
	}
}

func configDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".kanca"
	}
	return filepath.Join(home, ".kanca")
}
