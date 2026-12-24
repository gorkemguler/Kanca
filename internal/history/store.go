// Package history keeps a searchable, bounded log of captured proxy flows.
// It is safe for concurrent use by the proxy (writer) and the UI (reader).
package history

import (
	"bytes"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// Entry is a lightweight projection of a Flow for list rendering. The full
// Flow (with bodies) is fetched separately by ID.
type Entry struct {
	ID         int64  `json:"id"`
	Method     string `json:"method"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	StatusCode int    `json:"statusCode"`
	Length     int    `json:"length"`
	MIME       string `json:"mime"`
	DurationMs int64  `json:"durationMs"`
	Comment    string `json:"comment,omitempty"`
	Highlight  string `json:"highlight,omitempty"`
	Error      string `json:"error,omitempty"`
	InProgress bool   `json:"inProgress,omitempty"`
}

// Store is a ring buffer of flows keyed by ID with a fast index for retrieval.
// The flows in it are never modified: a change replaces the flow with a copy.
type Store struct {
	mu       sync.RWMutex
	max      int
	maxBytes int64
	order    []int64
	byID     map[int64]*proxy.Flow
	bytes    int64
	evicted  int

	// listeners are notified (id) whenever a flow is added.
	listeners []func(int64)
	onEvict   func(ids []int64)
}

// New returns a store that retains at most max flows (0 or negative means an
// effectively unbounded 100k cap to avoid unbounded memory growth).
func New(max int) *Store {
	if max <= 0 {
		max = 100_000
	}
	return &Store{
		max:  max,
		byID: make(map[int64]*proxy.Flow, 1024),
	}
}

// LimitBytes makes the store drop its oldest flows once those it retains take
// more than n bytes. 0 means no limit.
func (s *Store) LimitBytes(n int64) {
	s.mu.Lock()
	s.maxBytes = n
	s.evict()
	s.mu.Unlock()
}

// Evicted reports how many flows were dropped to stay within the limits since
// the store was last cleared.
func (s *Store) Evicted() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.evicted
}

// Subscribe registers fn to be called with the ID of each newly added flow.
func (s *Store) Subscribe(fn func(int64)) {
	s.mu.Lock()
	s.listeners = append(s.listeners, fn)
	s.mu.Unlock()
}

// OnEvict registers fn to be called with the IDs of the flows that Add drops to
// stay within the limits.
func (s *Store) OnEvict(fn func(ids []int64)) {
	s.mu.Lock()
	s.onEvict = fn
	s.mu.Unlock()
}

// Add records a flow, evicting the oldest when at capacity. A flow with an ID
// that is already there replaces it, as one in progress is by its complete
// version, and keeps the comment and highlight the user gave it.
func (s *Store) Add(f *proxy.Flow) {
	s.mu.Lock()
	if old, exists := s.byID[f.ID]; !exists {
		s.order = append(s.order, f.ID)
	} else {
		s.bytes -= size(old)
		if f.Comment == "" && f.Highlight == "" && (old.Comment != "" || old.Highlight != "") {
			f = annotated(f, old.Comment, old.Highlight)
		}
	}
	s.byID[f.ID] = f
	s.bytes += size(f)
	dropped := s.evict()
	listeners := make([]func(int64), len(s.listeners))
	copy(listeners, s.listeners)
	onEvict := s.onEvict
	s.mu.Unlock()

	for _, fn := range listeners {
		fn(f.ID)
	}
	if onEvict != nil && len(dropped) > 0 {
		onEvict(dropped)
	}
}

// Load replaces the contents with flows, for instance those of a project file.
// Subscribers aren't notified.
func (s *Store) Load(flows []*proxy.Flow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear(len(flows))
	for _, f := range flows {
		if old, exists := s.byID[f.ID]; exists {
			s.bytes -= size(old)
		} else {
			s.order = append(s.order, f.ID)
		}
		s.byID[f.ID] = f
		s.bytes += size(f)
	}
	s.evict()
}

// Append adds flows, for instance imported ones, without notifying
// subscribers. None may have the ID of one that is there.
func (s *Store) Append(flows []*proxy.Flow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range flows {
		s.order = append(s.order, f.ID)
		s.byID[f.ID] = f
		s.bytes += size(f)
	}
	s.evict()
}

// evict drops the oldest flows until the limits are met and returns their IDs.
// The newest one stays whatever its size. The caller holds mu.
func (s *Store) evict() []int64 {
	n := 0
	for len(s.order)-n > 1 && (len(s.order)-n > s.max || s.maxBytes > 0 && s.bytes > s.maxBytes) {
		oldest := s.order[n]
		s.bytes -= size(s.byID[oldest])
		delete(s.byID, oldest)
		n++
	}
	dropped := s.order[:n:n]
	s.order = s.order[n:]
	s.evicted += n
	return dropped
}

// size estimates the memory a flow takes.
func size(f *proxy.Flow) int64 {
	n := 2048 // the struct, headers and index entries
	for _, m := range []*proxy.Message{&f.Request, &f.Response} {
		n += len(m.Raw)
		if tail := len(m.Raw) - len(m.Body); len(m.Body) > 0 && (tail < 0 || &m.Raw[tail] != &m.Body[0]) {
			n += len(m.Body) // stored apart from Raw
		}
	}
	return int64(n)
}

// Snapshot returns all retained flows in capture order (oldest first). The
// slice is a fresh copy; the flows themselves are shared, so callers must not
// mutate them.
func (s *Store) Snapshot() []*proxy.Flow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*proxy.Flow, 0, len(s.order))
	for _, id := range s.order {
		if f := s.byID[id]; f != nil {
			out = append(out, f)
		}
	}
	return out
}

// Get returns the full flow for id.
func (s *Store) Get(id int64) (*proxy.Flow, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	return f, ok
}

// Len reports the number of retained flows.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Clear discards all retained flows.
func (s *Store) Clear() {
	s.mu.Lock()
	s.clear(1024)
	s.mu.Unlock()
}

func (s *Store) clear(room int) {
	s.order, s.bytes, s.evicted = nil, 0, 0
	s.byID = make(map[int64]*proxy.Flow, room)
}

// Annotate sets a flow's user comment and highlight colour. Empty strings
// clear the field. It returns false for unknown IDs.
func (s *Store) Annotate(id int64, comment, highlight string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return false
	}
	s.byID[id] = annotated(f, comment, highlight)
	return true
}

func annotated(f *proxy.Flow, comment, highlight string) *proxy.Flow {
	cp := *f
	cp.Comment, cp.Highlight = comment, highlight
	return &cp
}

// Filter narrows which entries List returns.
type Filter struct {
	// Text matches (case-insensitive) against method, host, path and comment.
	Text string
	// Methods, when non-empty, restricts to these HTTP methods.
	Methods []string
	// Scope, when set, hides the hosts it doesn't accept.
	Scope func(host string) bool
	// HideStatus lists status codes to omit (e.g. 404s).
	HideStatus map[int]bool
	// SearchBodies, when true, also matches Text against the request and
	// response bodies (slower over a large history, so it is opt-in).
	SearchBodies bool
}

func (f Filter) matches(e *proxy.Flow) bool {
	if len(f.Methods) > 0 {
		ok := false
		for _, m := range f.Methods {
			if strings.EqualFold(m, e.Method) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.HideStatus != nil && f.HideStatus[e.StatusCode] {
		return false
	}
	if f.Scope != nil && !f.Scope(hostOnly(e.Host)) {
		return false
	}
	if f.Text != "" {
		needle := strings.ToLower(f.Text)
		hay := strings.ToLower(e.Method + " " + e.Host + " " + e.Path + " " + e.Comment)
		return strings.Contains(hay, needle) || f.SearchBodies &&
			(containsFold(e.Request.Body, needle) || containsFold(e.Response.DecodedBody(), needle))
	}
	return true
}

// containsFold reports whether b contains the lower-case needle, whatever the
// case in b. It copies b only for a needle that isn't plain ASCII.
func containsFold(b []byte, needle string) bool {
	for i := 0; i < len(needle); i++ {
		if needle[i] >= utf8.RuneSelf {
			return strings.Contains(strings.ToLower(string(b)), needle)
		}
	}
	if needle == "" {
		return true
	}
	// Jump between occurrences of the first letter, in either case.
	lower, upper := needle[0], needle[0]
	if 'a' <= lower && lower <= 'z' {
		upper -= 'a' - 'A'
	}
	nextLower, nextUpper := -1, -1 // the next occurrence of each, once looked up
	for i := 0; i+len(needle) <= len(b); i++ {
		if nextLower < i {
			nextLower = indexFrom(b, i, lower)
		}
		if nextUpper < i {
			nextUpper = indexFrom(b, i, upper)
		}
		if i = min(nextLower, nextUpper); i+len(needle) > len(b) {
			break
		}
		if equalFoldASCII(b[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

// indexFrom returns the index of c in b at or after i, or len(b).
func indexFrom(b []byte, i int, c byte) int {
	if j := bytes.IndexByte(b[i:], c); j >= 0 {
		return i + j
	}
	return len(b)
}

func equalFoldASCII(b []byte, lower string) bool {
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// List returns matching entries newest-first. A zero Filter returns all.
func (s *Store) List(filter Filter) []Entry {
	return entries(s.Snapshot(), filter)
}

// Entries returns the entries of those among ids that are retained and match,
// newest first.
func (s *Store) Entries(ids []int64, filter Filter) []Entry {
	s.mu.RLock()
	flows := make([]*proxy.Flow, 0, len(ids))
	for _, id := range ids {
		if f := s.byID[id]; f != nil {
			flows = append(flows, f)
		}
	}
	s.mu.RUnlock()
	return entries(flows, filter)
}

// entries filters flows on all processors, since searching bodies means
// unpacking them. It doesn't hold the store's lock, so capturing goes on.
func entries(flows []*proxy.Flow, filter Filter) []Entry {
	keep := make([]bool, len(flows))
	match := func(i int) { keep[i] = filter.matches(flows[i]) }
	if workers := min(runtime.GOMAXPROCS(0), len(flows)); filter.SearchBodies && workers > 1 {
		var next atomic.Int64
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := int(next.Add(1)) - 1; i < len(flows); i = int(next.Add(1)) - 1 {
					match(i)
				}
			}()
		}
		wg.Wait()
	} else {
		for i := range flows {
			match(i)
		}
	}
	out := make([]Entry, 0, len(flows))
	for i, f := range flows {
		if keep[i] {
			out = append(out, toEntry(f))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

func toEntry(f *proxy.Flow) Entry {
	return Entry{
		ID:         f.ID,
		Method:     f.Method,
		Scheme:     f.Scheme,
		Host:       f.Host,
		Path:       f.Path,
		StatusCode: f.StatusCode,
		Length:     len(f.Response.Body),
		MIME:       mimeOf(f),
		DurationMs: f.Duration,
		Comment:    f.Comment,
		Highlight:  f.Highlight,
		Error:      f.Error,
		InProgress: f.InProgress,
	}
}

func mimeOf(f *proxy.Flow) string {
	ct := f.Response.Headers.Get("Content-Type")
	if ct == "" {
		return ""
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		return strings.TrimSpace(ct[:i])
	}
	return ct
}

func hostOnly(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 {
		// Avoid stripping the colon in an IPv6 literal without a port.
		if !strings.Contains(authority[i+1:], "]") {
			return authority[:i]
		}
	}
	return authority
}
