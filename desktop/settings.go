package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/safefile"
	"github.com/gorkemguler/kanca/internal/scope"
)

// settings are what Kanca remembers from one run to the next. Captured traffic
// isn't part of it: that is only ever saved to a project, when the user asks.
type settings struct {
	Listen               string       `json:"listen,omitempty"`
	Targets              []string     `json:"targets,omitempty"`
	RecordOnlyTargets    bool         `json:"recordOnlyTargets,omitempty"`
	Passthrough          []string     `json:"passthrough,omitempty"`
	InterceptResponses   bool         `json:"interceptResponses,omitempty"`
	InterceptOnlyTargets bool         `json:"interceptOnlyTargets,omitempty"`
	Rules                []rules.Rule `json:"rules,omitempty"`
}

func (a *App) settingsPath() string { return filepath.Join(a.dir, "settings.json") }

// loadSettings restores the settings of the last run. Interception itself
// always starts off, or the first page would seem to hang.
func (a *App) loadSettings() error {
	data, err := os.ReadFile(a.settingsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var s settings
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if host, port, err := net.SplitHostPort(s.Listen); err == nil {
		if proxy.IsWildcard(s.Listen) {
			// The next network may not be one to open the proxy to.
			host = "127.0.0.1"
		}
		a.addr = net.JoinHostPort(host, port)
	}
	a.scopeHosts, a.scopeEnabled = scope.Normalize(s.Targets), s.RecordOnlyTargets
	a.passHosts = scope.Normalize(s.Passthrough)
	a.intercept.Responses, a.intercept.OnlyTargets = s.InterceptResponses, s.InterceptOnlyTargets
	return a.rules.Replace(s.Rules)
}

// saveSettings writes the settings, best effort: failing to must not get in the
// way of what the user is doing.
func (a *App) saveSettings() {
	if a.dir == "" {
		return
	}
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	sc, ic := a.GetScope(), a.interceptOptions()
	data, err := json.MarshalIndent(settings{
		Listen:               a.GetStatus().Addr,
		Targets:              sc.Hosts,
		RecordOnlyTargets:    sc.Enabled,
		Passthrough:          a.GetPassthrough(),
		InterceptResponses:   ic.Responses,
		InterceptOnlyTargets: ic.OnlyTargets,
		Rules:                a.rules.List(),
	}, "", "  ")
	if err == nil {
		err = safefile.Write(a.settingsPath(), data)
	}
	if err != nil {
		log.Printf("kanca: settings weren't saved: %v", err)
	}
}
