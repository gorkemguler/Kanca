package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorkemguler/kanca/internal/project"
	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rawtext"
)

// What the WebSocket log keeps. Beyond it the oldest is dropped.
const (
	maxWSSessions = 500
	maxWSFrames   = 5000 // per connection
	maxWSBytes    = 128 << 20
)

// WSSession describes a WebSocket connection.
type WSSession struct {
	ID       int64     `json:"id"`
	Host     string    `json:"host"`
	URL      string    `json:"url"`
	Open     bool      `json:"open"`
	OpenedAt time.Time `json:"openedAt"`
	ClosedAt time.Time `json:"closedAt,omitzero"`
	// Frames counts what crossed the connection, including the Dropped ones
	// that aren't kept any more.
	Frames  int64 `json:"frames"`
	Dropped int64 `json:"dropped"`
}

// WSFrameView describes a captured WebSocket frame.
type WSFrameView struct {
	// Seq numbers the frames of a connection from 1.
	Seq       int64     `json:"seq"`
	Direction string    `json:"direction"`
	Opcode    string    `json:"opcode"`
	Final     bool      `json:"final"`
	Masked    bool      `json:"masked"`
	Length    int       `json:"length"`
	Preview   string    `json:"preview"`
	At        time.Time `json:"at"`
}

// WSFrames are frames of one connection, oldest first.
type WSFrames struct {
	Session WSSession     `json:"session"`
	Frames  []WSFrameView `json:"frames"`
}

// WSPayload is the content of a frame to read: text, or a hex dump.
type WSPayload struct {
	Text string `json:"text"`
	Hex  bool   `json:"hex"`
	// Shown is how many of the frame's bytes Text covers.
	Shown int `json:"shown"`
}

type wsFrame struct {
	proxy.WSFrame
	seq int64
	at  time.Time
}

type wsSession struct {
	id                 int64
	host, url          string
	openedAt, closedAt time.Time
	open               bool
	frames             []wsFrame // the latest ones
	last               int64     // the number of the last frame
	bytes              int
}

func (s *wsSession) view() WSSession {
	return WSSession{
		ID: s.id, Host: s.host, URL: s.url, Open: s.open, OpenedAt: s.openedAt, ClosedAt: s.closedAt,
		Frames: s.last, Dropped: s.last - int64(len(s.frames)),
	}
}

func (s *wsSession) dropOldest() (size int) {
	size = len(s.frames[0].Payload)
	s.frames[0].Payload = nil
	s.frames = s.frames[1:]
	s.bytes -= size
	return size
}

// wsStore is an in-memory, bounded log of WebSocket connections and their
// frames, fed by the proxy's OnWSOpen/OnWSFrame/OnWSClose hooks.
type wsStore struct {
	mu       sync.Mutex
	order    []*wsSession // oldest first
	byID     map[int64]*wsSession
	bytes    int
	onChange func(id int64)
}

func newWSStore() *wsStore {
	return &wsStore{byID: make(map[int64]*wsSession)}
}

func (s *wsStore) onOpen(id int64, host, url string) {
	s.mu.Lock()
	s.session(id, host, url)
	s.mu.Unlock()
	s.changed(id)
}

func (s *wsStore) onFrame(id int64, host, url string, f proxy.WSFrame) {
	s.mu.Lock()
	sess := s.session(id, host, url)
	sess.last++
	s.keep(sess, wsFrame{WSFrame: f, seq: sess.last, at: time.Now()})
	s.mu.Unlock()
	s.changed(id)
}

func (s *wsStore) onClose(id int64, _, _ string) {
	s.mu.Lock()
	if sess := s.byID[id]; sess != nil {
		sess.open, sess.closedAt = false, time.Now()
	}
	s.mu.Unlock()
	s.changed(id)
}

func (s *wsStore) changed(id int64) {
	if s.onChange != nil {
		s.onChange(id)
	}
}

// session returns the connection with that ID, which is new if it isn't known:
// the log may have been cleared since it opened. The caller holds mu.
func (s *wsStore) session(id int64, host, url string) *wsSession {
	sess := s.byID[id]
	if sess == nil {
		sess = &wsSession{id: id, host: host, url: url, open: true, openedAt: time.Now()}
		s.insert(sess)
	}
	return sess
}

func (s *wsStore) insert(sess *wsSession) {
	s.byID[sess.id] = sess
	s.order = append(s.order, sess)
	if len(s.order) <= maxWSSessions {
		return
	}
	drop := 0 // unless one is closed, the oldest has to go
	for i, o := range s.order {
		if !o.open {
			drop = i
			break
		}
	}
	old := s.order[drop]
	s.bytes -= old.bytes
	delete(s.byID, old.id)
	s.order = append(s.order[:drop:drop], s.order[drop+1:]...)
}

func (s *wsStore) keep(sess *wsSession, f wsFrame) {
	sess.frames = append(sess.frames, f)
	sess.bytes += len(f.Payload)
	s.bytes += len(f.Payload)
	if len(sess.frames) > maxWSFrames {
		s.bytes -= sess.dropOldest()
	}
	for s.bytes > maxWSBytes {
		largest := s.order[0]
		for _, o := range s.order {
			if o.bytes > largest.bytes {
				largest = o
			}
		}
		s.bytes -= largest.dropOldest()
	}
}

// List describes all connections, oldest first.
func (s *wsStore) List() []WSSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WSSession, 0, len(s.order))
	for _, sess := range s.order {
		out = append(out, sess.view())
	}
	return out
}

func (s *wsStore) framesAfter(id, after int64) (WSFrames, bool) {
	s.mu.Lock()
	sess := s.byID[id]
	if sess == nil {
		s.mu.Unlock()
		return WSFrames{}, false
	}
	out := WSFrames{Session: sess.view()}
	kept := sess.frames
	if len(kept) > 0 {
		kept = kept[min(len(kept), max(0, int(after+1-kept[0].seq))):]
	}
	frames := append([]wsFrame(nil), kept...)
	s.mu.Unlock()

	out.Frames = make([]WSFrameView, 0, len(frames))
	for _, f := range frames {
		out.Frames = append(out.Frames, WSFrameView{
			Seq: f.seq, Direction: f.Direction, Opcode: f.Opcode.String(), Final: f.Final, Masked: f.Masked,
			Length: len(f.Payload), Preview: preview(f.WSFrame), At: f.at,
		})
	}
	return out, true
}

func (s *wsStore) frame(id, seq int64) (proxy.WSFrame, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.byID[id]; sess != nil && len(sess.frames) > 0 {
		if i := seq - sess.frames[0].seq; i >= 0 && i < int64(len(sess.frames)) {
			return sess.frames[i].WSFrame, true
		}
	}
	return proxy.WSFrame{}, false
}

// Clear discards everything.
func (s *wsStore) Clear() { s.restore(nil) }

// save returns the log for a project file.
func (s *wsStore) save() []project.WebSocket {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []project.WebSocket
	for _, sess := range s.order {
		w := project.WebSocket{ID: sess.id, Host: sess.host, URL: sess.url, OpenedAt: sess.openedAt, ClosedAt: sess.closedAt}
		for _, f := range sess.frames {
			w.Frames = append(w.Frames, project.WebSocketFrame{
				Direction: f.Direction, Opcode: f.Opcode.String(), Final: f.Final, Masked: f.Masked, At: f.at, Payload: f.Payload,
			})
		}
		out = append(out, w)
	}
	return out
}

// restore replaces the log with a saved one, whose connections are over.
func (s *wsStore) restore(saved []project.WebSocket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order, s.byID, s.bytes = nil, make(map[int64]*wsSession), 0
	for _, w := range saved {
		sess := &wsSession{id: w.ID, host: w.Host, url: w.URL, openedAt: w.OpenedAt, closedAt: w.ClosedAt}
		s.insert(sess)
		for _, f := range w.Frames {
			sess.last++
			s.keep(sess, wsFrame{seq: sess.last, at: f.At, WSFrame: proxy.WSFrame{
				Direction: f.Direction, Opcode: opcode(f.Opcode), Final: f.Final, Masked: f.Masked, Payload: f.Payload,
			}})
		}
	}
}

func opcode(name string) proxy.WSOpcode {
	for op := proxy.WSOpcode(0); op < 16; op++ {
		if op.String() == name {
			return op
		}
	}
	return proxy.WSOpBinary
}

const maxPreview = 300

// preview returns the beginning of a frame's payload on one line.
func preview(f proxy.WSFrame) string {
	p := f.Payload
	switch {
	case f.Opcode == proxy.WSOpClose && len(p) >= 2:
		return strings.TrimSpace(fmt.Sprintf("%d %s", binary.BigEndian.Uint16(p), rawtext.View(p[2:])))
	case isText(p):
		cut := len(p) > maxPreview
		for p = p[:min(len(p), maxPreview)]; cut && !utf8.Valid(p); {
			p = p[:len(p)-1]
		}
		return strings.Join(strings.Fields(rawtext.View(p)), " ")
	}
	return hex.EncodeToString(p[:min(len(p), 48)])
}

// isText reports whether a payload can be shown as text. That goes for many
// binary frames too, and not for a text frame that is broken off in the middle
// of a character.
func isText(p []byte) bool {
	if !utf8.Valid(p) {
		return false
	}
	for _, c := range p {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7F {
			return false
		}
	}
	return true
}

// How much of a payload is shown.
const (
	maxTextShown = 4 << 20
	maxHexShown  = 64 << 10
)

func payloadView(p []byte) *WSPayload {
	if isText(p) {
		p = p[:min(len(p), maxTextShown)]
		return &WSPayload{Text: rawtext.View(p), Shown: len(p)}
	}
	p = p[:min(len(p), maxHexShown)]
	return &WSPayload{Text: hex.Dump(p), Hex: true, Shown: len(p)}
}

// GetWSSessions describes all captured WebSocket connections, oldest first.
func (a *App) GetWSSessions() []WSSession { return a.ws.List() }

// GetWSFrames returns the frames of a connection that came after the one with
// the number after.
func (a *App) GetWSFrames(id, after int64) (*WSFrames, error) {
	out, ok := a.ws.framesAfter(id, after)
	if !ok {
		return nil, fmt.Errorf("WebSocket connection #%d isn't kept any more", id)
	}
	return &out, nil
}

// GetWSFrame returns the payload of a frame.
func (a *App) GetWSFrame(id, seq int64) (*WSPayload, error) {
	f, ok := a.ws.frame(id, seq)
	if !ok {
		return nil, fmt.Errorf("frame %d isn't kept any more", seq)
	}
	return payloadView(f.Payload), nil
}

// ClearWSSessions discards all captured WebSocket connections and frames.
func (a *App) ClearWSSessions() { a.ws.Clear() }
