package main

import (
	"context"
	"fmt"

	"github.com/gorkemguler/kanca/internal/rawtext"
	"github.com/gorkemguler/kanca/internal/repeater"
)

// RepeaterTabView is a repeater tab as the frontend sees it, with the request as
// text to edit.
type RepeaterTabView struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Raw    string `json:"raw"`
	// Sent is how many exchanges RepeaterExchange can return.
	Sent int `json:"sent"`
}

func (a *App) repeaterTab(t repeater.Tab) *RepeaterTabView {
	return &RepeaterTabView{ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: a.text.Encode(t.Raw), Sent: len(t.History)}
}

// RepeaterTabs returns the open tabs, oldest first.
func (a *App) RepeaterTabs() []*RepeaterTabView {
	out := []*RepeaterTabView{}
	for _, t := range a.rep.Tabs() {
		out = append(out, a.repeaterTab(t))
	}
	return out
}

// RepeaterFromFlow opens a new repeater tab seeded from a captured flow.
func (a *App) RepeaterFromFlow(id int64) (*RepeaterTabView, error) {
	f, err := a.flow(id)
	if err != nil {
		return nil, err
	}
	return a.repeaterTab(a.rep.NewTab("", f.Scheme, f.Host, f.Request.Raw)), nil
}

// RepeaterNewTab opens a tab with the request that text describes.
func (a *App) RepeaterNewTab(scheme, host, text string) (*RepeaterTabView, error) {
	raw, err := a.text.Decode(text)
	if err != nil {
		return nil, err
	}
	return a.repeaterTab(a.rep.NewTab("", scheme, host, raw)), nil
}

// RepeaterUpdate stores edits to a tab.
func (a *App) RepeaterUpdate(id int64, scheme, host, text string) error {
	t, ok := a.rep.Get(id)
	if !ok {
		return errNoTab(id)
	}
	raw, err := a.text.Edited(t.Raw, text)
	if err != nil {
		return err
	}
	a.rep.Update(id, scheme, host, raw)
	return nil
}

// RepeaterResult is what sending a tab's request led to.
type RepeaterResult struct {
	Flow *FlowView `json:"flow"`
	// Raw is the tab's request with the length corrected.
	Raw string `json:"raw"`
	// Sent is how many exchanges RepeaterExchange can return now.
	Sent int `json:"sent"`
}

// RepeaterSend stores edits to a tab, sends its request and returns the
// exchange. With fixLength, Content-Length is set to the length of the body
// first.
func (a *App) RepeaterSend(id int64, scheme, host, text string, fixLength bool) (*RepeaterResult, error) {
	if err := a.RepeaterUpdate(id, scheme, host, text); err != nil {
		return nil, err
	}
	t, _ := a.rep.Get(id)
	if fixLength {
		t.Raw = rawtext.FixLength(t.Raw)
		a.rep.Update(id, scheme, host, t.Raw)
	}
	f, ok := a.rep.Send(context.Background(), id)
	if !ok {
		return nil, errNoTab(id)
	}
	after, _ := a.rep.Get(id)
	return &RepeaterResult{Flow: a.toFlowView(f), Raw: a.text.Encode(t.Raw), Sent: len(after.History)}, nil
}

// RepeaterCancel gives up the request a tab is waiting for.
func (a *App) RepeaterCancel(id int64) { a.rep.Cancel(id) }

// RepeaterExchange returns one of a tab's exchanges, counted from 0.
func (a *App) RepeaterExchange(id int64, index int) (*FlowView, error) {
	t, ok := a.rep.Get(id)
	if !ok {
		return nil, errNoTab(id)
	}
	if index < 0 || index >= len(t.History) {
		return nil, fmt.Errorf("the tab has no exchange %d", index+1)
	}
	return a.toFlowView(t.History[index]), nil
}

// RepeaterClose removes a tab.
func (a *App) RepeaterClose(id int64) { a.rep.Close(id) }

func errNoTab(id int64) error { return fmt.Errorf("repeater tab %d isn't open any more", id) }
