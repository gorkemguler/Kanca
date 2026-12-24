package main

import (
	"bytes"
	"errors"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// InterceptOptions says what is held for editing on its way through. They
// belong to the app rather than to a running proxy, so they can be set before
// it starts and outlast a restart of it.
type InterceptOptions struct {
	Enabled   bool `json:"enabled"`
	Responses bool `json:"responses"`
	// OnlyTargets lets everything else pass. It has no effect without targets.
	OnlyTargets bool `json:"onlyTargets"`
}

// InterceptState is what the Intercept tab shows.
type InterceptState struct {
	InterceptOptions
	Held []HeldItem `json:"held"`
}

// HeldItem describes a message that waits for a decision, first come first.
type HeldItem struct {
	ID        int64  `json:"id"`
	Direction string `json:"direction"`
	Method    string `json:"method"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	Length    int    `json:"length"`
}

// HeldView is a held message as text to edit.
type HeldView struct {
	HeldItem
	Raw string `json:"raw"`
}

func toHeldItem(h *proxy.Held) HeldItem {
	return HeldItem{ID: h.ID, Direction: string(h.Direction), Method: h.Method, Host: h.Host, URL: h.URL, Length: len(h.Raw)}
}

func (a *App) interceptOptions() InterceptOptions {
	a.interceptMu.Lock()
	defer a.interceptMu.Unlock()
	return a.intercept
}

// GetIntercept returns the options and what is held right now.
func (a *App) GetIntercept() InterceptState {
	st := InterceptState{InterceptOptions: a.interceptOptions(), Held: []HeldItem{}}
	for _, h := range a.held() {
		st.Held = append(st.Held, toHeldItem(h))
	}
	return st
}

// SetIntercept changes what is held. Messages that wait but no longer would
// are let through.
func (a *App) SetIntercept(opts InterceptOptions) InterceptState {
	a.interceptMu.Lock()
	a.intercept = opts
	a.interceptMu.Unlock()
	a.withProxy(a.applyIntercept)
	a.saveSettings()
	a.emit("intercept:changed", nil)
	return a.GetIntercept()
}

func (a *App) applyIntercept(p *proxy.Proxy) {
	opts, ic := a.interceptOptions(), p.Interceptor()
	if opts.OnlyTargets {
		ic.SetFilter(a.targetMatcher())
	} else {
		ic.SetFilter(nil)
	}
	ic.SetInterceptResponses(opts.Responses)
	ic.SetEnabled(opts.Enabled)
	ic.Recheck()
}

func (a *App) held() []*proxy.Held {
	var out []*proxy.Held
	a.withProxy(func(p *proxy.Proxy) { out = p.Interceptor().Pending() })
	return out
}

var errNotHeld = errors.New("this message isn't waiting any more: its client gave up, or it was let through")

func (a *App) findHeld(id int64) (*proxy.Held, error) {
	for _, h := range a.held() {
		if h.ID == id {
			return h, nil
		}
	}
	return nil, errNotHeld
}

// GetHeld returns a held message to edit.
func (a *App) GetHeld(id int64) (*HeldView, error) {
	h, err := a.findHeld(id)
	if err != nil {
		return nil, err
	}
	return &HeldView{HeldItem: toHeldItem(h), Raw: a.text.Encode(h.Raw)}, nil
}

// ForwardHeld sends a held message on as text describes it.
func (a *App) ForwardHeld(id int64, text string) error {
	h, err := a.findHeld(id)
	if err != nil {
		return err
	}
	raw, err := a.text.Edited(h.Raw, text)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, h.Raw) {
		raw = nil
	}
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().Resolve(id, proxy.DecisionForward, raw) })
	return nil
}

// DropHeld drops a held item.
func (a *App) DropHeld(id int64) {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().Resolve(id, proxy.DecisionDrop, nil) })
}

// ForwardAll releases every held item, unchanged.
func (a *App) ForwardAll() {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().ForwardAll() })
}
