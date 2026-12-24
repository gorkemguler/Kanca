// Package repeater lets an operator take a captured request, edit it freely
// and resend it as many times as needed, keeping the response history per tab.
package repeater

import (
	"context"
	"sort"
	"strconv"
	"sync"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// A tab remembers its latest exchanges, as long as they aren't too large.
const (
	maxHistory      = 100
	maxHistoryBytes = 64 << 20
)

// Tab is a single repeater workspace: an editable request bound to a target,
// plus the flows produced by sending it.
type Tab struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Raw    []byte `json:"raw"`

	// History holds past sends, newest last.
	History []*proxy.Flow `json:"history"`

	// stop cancels the request being sent, if any.
	stop context.CancelFunc
}

// Repeater owns a set of tabs and a shared sender.
type Repeater struct {
	mu     sync.Mutex
	seq    int64
	tabs   map[int64]*Tab
	sender *proxy.Sender
}

// New builds a Repeater. insecure controls upstream TLS verification.
func New(insecure bool) *Repeater {
	return &Repeater{
		tabs:   make(map[int64]*Tab),
		sender: proxy.NewSender(proxy.SenderConfig{InsecureUpstream: insecure}),
	}
}

// NewTab creates a tab seeded with the given request. name may be empty.
func (r *Repeater) NewTab(name, scheme, host string, raw []byte) Tab {
	r.mu.Lock()
	defer r.mu.Unlock()
	return *r.add(name, scheme, host, raw)
}

func (r *Repeater) add(name, scheme, host string, raw []byte) *Tab {
	r.seq++
	if name == "" {
		name = "Tab " + strconv.FormatInt(r.seq, 10)
	}
	t := &Tab{ID: r.seq, Name: name, Scheme: scheme, Host: host, Raw: raw}
	r.tabs[t.ID] = t
	return t
}

// Restore replaces all tabs with saved ones, of which only the name, target
// and request matter.
func (r *Repeater) Restore(saved []Tab) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.tabs {
		r.remove(id)
	}
	for _, t := range saved {
		r.add(t.Name, t.Scheme, t.Host, t.Raw)
	}
}

// Update replaces a tab's editable request bytes and target.
func (r *Repeater) Update(id int64, scheme, host string, raw []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok {
		return false
	}
	t.Scheme, t.Host, t.Raw = scheme, host, raw
	return true
}

// Send dispatches the tab's current request and appends the resulting flow to
// its history, returning that flow. A request the tab is still waiting for is
// given up.
func (r *Repeater) Send(ctx context.Context, id int64) (*proxy.Flow, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.mu.Lock()
	t, ok := r.tabs[id]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	if t.stop != nil {
		t.stop()
	}
	t.stop = cancel
	scheme, host, raw := t.Scheme, t.Host, append([]byte(nil), t.Raw...)
	r.mu.Unlock()

	f := r.sender.Send(ctx, raw, scheme, host)

	r.mu.Lock()
	t.record(f)
	r.mu.Unlock()
	return f, true
}

// Cancel gives up the request a tab is waiting for, which then ends in an
// error.
func (r *Repeater) Cancel(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.tabs[id]; t != nil && t.stop != nil {
		t.stop()
	}
}

func (t *Tab) record(f *proxy.Flow) {
	h := append(t.History[:len(t.History):len(t.History)], f)
	size := 0
	for i := len(h) - 1; i >= 0; i-- {
		size += len(h[i].Request.Raw) + len(h[i].Response.Raw)
		if i < len(h)-1 && (size > maxHistoryBytes || len(h)-i > maxHistory) {
			h = h[i+1:]
			break
		}
	}
	t.History = h
}

// Get returns a tab.
func (r *Repeater) Get(id int64) (Tab, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok {
		return Tab{}, false
	}
	return *t, true
}

// Tabs returns a snapshot of all tabs, oldest first.
func (r *Repeater) Tabs() []Tab {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Tab, 0, len(r.tabs))
	for _, t := range r.tabs {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Close removes a tab and gives up what it is waiting for.
func (r *Repeater) Close(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remove(id)
}

func (r *Repeater) remove(id int64) {
	if t := r.tabs[id]; t != nil && t.stop != nil {
		t.stop()
	}
	delete(r.tabs, id)
}
