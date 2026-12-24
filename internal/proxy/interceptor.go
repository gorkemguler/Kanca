package proxy

import (
	"context"
	"sort"
	"sync"
)

// Direction identifies which half of a transaction an intercepted item holds.
type Direction string

const (
	DirectionRequest  Direction = "request"
	DirectionResponse Direction = "response"
)

// Decision is the resolution the user (or a rule) applies to a held item.
type Decision int

const (
	// DecisionForward sends the item on, using EditedRaw when non-nil.
	DecisionForward Decision = iota
	// DecisionDrop abandons the transaction; the client gets an error page.
	DecisionDrop
)

// Held is a transaction paused by the interceptor awaiting a Decision. The
// resolve channel is buffered with capacity 1 so Resolve never blocks.
type Held struct {
	ID        int64     `json:"id"`
	Direction Direction `json:"direction"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Raw       []byte    `json:"raw"`

	resolve chan Resolution
	seq     int64
}

// Resolution carries the user's choice back to the paused round trip.
type Resolution struct {
	Decision  Decision
	EditedRaw []byte // when non-nil, replaces the on-the-wire bytes
}

// Interceptor holds transactions when enabled and releases them once a
// Decision arrives. When disabled it passes everything through untouched.
//
// The zero value is not usable; construct with newInterceptor.
type Interceptor struct {
	mu                 sync.RWMutex
	enabled            bool
	interceptResponses bool
	// filter limits which hosts are held; nil holds every host.
	filter func(host string) bool

	seq     int64
	pending map[int64]*Held
	// onHold and onRelease are invoked (without locks held) when an item
	// joins or leaves the queue, so the UI layer can show it. May be nil.
	onHold    func(*Held)
	onRelease func(id int64)
}

func newInterceptor() *Interceptor {
	return &Interceptor{pending: make(map[int64]*Held)}
}

// SetEnabled toggles request interception. Disabling it does not auto-forward
// already-held items; call Recheck for that.
func (ic *Interceptor) SetEnabled(v bool) {
	ic.mu.Lock()
	ic.enabled = v
	ic.mu.Unlock()
}

// SetInterceptResponses toggles whether responses are also held.
func (ic *Interceptor) SetInterceptResponses(v bool) {
	ic.mu.Lock()
	ic.interceptResponses = v
	ic.mu.Unlock()
}

// SetFilter limits interception to the hosts fn accepts; everything else
// passes. A nil fn (the default) holds every host.
func (ic *Interceptor) SetFilter(fn func(host string) bool) {
	ic.mu.Lock()
	ic.filter = fn
	ic.mu.Unlock()
}

// Enabled reports whether request interception is active.
func (ic *Interceptor) Enabled() bool {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return ic.enabled
}

func (ic *Interceptor) setOnHold(fn func(*Held)) {
	ic.mu.Lock()
	ic.onHold = fn
	ic.mu.Unlock()
}

func (ic *Interceptor) setOnRelease(fn func(int64)) {
	ic.mu.Lock()
	ic.onRelease = fn
	ic.mu.Unlock()
}

// holds reports whether a message for authority would be held right now.
func (ic *Interceptor) holds(dir Direction, authority string) bool {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return ic.holdsLocked(dir, authority)
}

func (ic *Interceptor) holdsLocked(dir Direction, authority string) bool {
	return ic.enabled && (dir == DirectionRequest || ic.interceptResponses) &&
		(ic.filter == nil || ic.filter(hostOnly(authority)))
}

// hold blocks the calling round trip until a Decision is supplied for the
// given direction. When interception for that direction is off it returns a
// forward-through resolution immediately. If ctx ends first, because the
// client gave up waiting, the item leaves the queue as dropped.
func (ic *Interceptor) hold(ctx context.Context, id int64, dir Direction, host, method, url string, raw []byte) Resolution {
	ic.mu.Lock()
	if !ic.holdsLocked(dir, host) {
		ic.mu.Unlock()
		return Resolution{Decision: DecisionForward}
	}
	ic.seq++
	h := &Held{
		ID:        id,
		Direction: dir,
		Host:      host,
		Method:    method,
		URL:       url,
		Raw:       raw,
		resolve:   make(chan Resolution, 1),
		seq:       ic.seq,
	}
	ic.pending[id] = h
	onHold := ic.onHold
	ic.mu.Unlock()

	if onHold != nil {
		onHold(h)
	}

	var r Resolution
	select {
	case r = <-h.resolve:
	case <-ctx.Done():
		r = Resolution{Decision: DecisionDrop}
	}

	ic.mu.Lock()
	delete(ic.pending, id)
	onRelease := ic.onRelease
	ic.mu.Unlock()
	if onRelease != nil {
		onRelease(id)
	}
	return r
}

// Resolve applies a Decision to a held item. editedRaw may be nil to forward
// the original bytes. It is a no-op if the id is unknown or already resolved.
func (ic *Interceptor) Resolve(id int64, decision Decision, editedRaw []byte) {
	ic.mu.RLock()
	h, ok := ic.pending[id]
	ic.mu.RUnlock()
	if !ok {
		return
	}
	select {
	case h.resolve <- Resolution{Decision: decision, EditedRaw: editedRaw}:
	default:
		// Already resolved; ignore the duplicate.
	}
}

// ForwardAll releases every held item with a plain forward decision.
func (ic *Interceptor) ForwardAll() {
	for _, h := range ic.Pending() {
		ic.Resolve(h.ID, DecisionForward, nil)
	}
}

// Recheck forwards the held items that the current settings wouldn't hold.
func (ic *Interceptor) Recheck() {
	for _, h := range ic.Pending() {
		if !ic.holds(h.Direction, h.Host) {
			ic.Resolve(h.ID, DecisionForward, nil)
		}
	}
}

// Pending returns a snapshot of currently held items, in the order they
// arrived.
func (ic *Interceptor) Pending() []*Held {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	out := make([]*Held, 0, len(ic.pending))
	for _, h := range ic.pending {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}
