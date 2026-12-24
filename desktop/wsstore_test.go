package main

import (
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/project"
	"github.com/gorkemguler/kanca/internal/proxy"
)

func text(dir, s string) proxy.WSFrame {
	return proxy.WSFrame{Direction: dir, Opcode: proxy.WSOpText, Final: true, Payload: []byte(s)}
}

func TestWSStoreLifecycle(t *testing.T) {
	a := &App{ws: newWSStore()}
	s := a.ws
	changes := 0
	s.onChange = func(id int64) {
		if id != 1 {
			t.Errorf("connection %d changed", id)
		}
		changes++
	}
	s.onOpen(1, "example.com", "wss://example.com/ws")
	s.onFrame(1, "example.com", "wss://example.com/ws", text("client->server", "{\"a\":\r\n1}"))
	s.onFrame(1, "example.com", "wss://example.com/ws", proxy.WSFrame{Direction: "server->client", Opcode: proxy.WSOpBinary, Final: true, Payload: []byte{0xff, 0x00}})
	s.onFrame(1, "example.com", "wss://example.com/ws", proxy.WSFrame{Direction: "server->client", Opcode: proxy.WSOpClose, Final: true, Payload: append([]byte{0x03, 0xe8}, "bye"...)})
	s.onClose(1, "example.com", "wss://example.com/ws")
	if changes != 5 {
		t.Errorf("%d changes reported, want 5", changes)
	}

	sessions := a.GetWSSessions()
	if len(sessions) != 1 || sessions[0].Open || sessions[0].Frames != 3 || sessions[0].ClosedAt.IsZero() {
		t.Fatalf("sessions = %+v", sessions)
	}
	all, err := a.GetWSFrames(1, 0)
	if err != nil || len(all.Frames) != 3 {
		t.Fatalf("frames = %+v, %v", all, err)
	}
	for i, want := range []string{`{"a": 1}`, "ff00", "1000 bye"} {
		if f := all.Frames[i]; f.Preview != want || f.Seq != int64(i)+1 {
			t.Errorf("frame %d = %+v, want %q", i, f, want)
		}
	}
	if later, _ := a.GetWSFrames(1, 2); len(later.Frames) != 1 || later.Frames[0].Opcode != "close" {
		t.Errorf("after the second: %+v", later)
	}
	if none, _ := a.GetWSFrames(1, 3); len(none.Frames) != 0 {
		t.Errorf("after the last: %+v", none)
	}
	if p, err := a.GetWSFrame(1, 1); err != nil || p.Hex || p.Text != "{\"a\":\n1}" {
		t.Errorf("text payload = %+v, %v", p, err)
	}
	if p, err := a.GetWSFrame(1, 2); err != nil || !p.Hex || !strings.Contains(p.Text, "ff 00") {
		t.Errorf("binary payload = %+v, %v", p, err)
	}
	if _, err := a.GetWSFrame(1, 4); err == nil {
		t.Error("there is no fourth frame")
	}
}

func TestWSStoreIsBounded(t *testing.T) {
	a := &App{ws: newWSStore()}
	for range maxWSFrames + 50 {
		a.ws.onFrame(1, "x", "wss://x/", text("client->server", "a"))
	}
	got, _ := a.GetWSFrames(1, 0)
	if len(got.Frames) != maxWSFrames || got.Session.Dropped != 50 || got.Frames[0].Seq != 51 {
		t.Fatalf("%d frames from #%d on, session %+v", len(got.Frames), got.Frames[0].Seq, got.Session)
	}
	if got, _ := a.GetWSFrames(1, 10); len(got.Frames) != maxWSFrames {
		t.Fatalf("after a dropped frame: %d frames", len(got.Frames))
	}

	// Memory: the connection that uses most of it loses its oldest frames.
	large := strings.Repeat("b", maxWSBytes/4)
	for range 6 {
		a.ws.onFrame(2, "y", "wss://y/", text("server->client", large))
	}
	if a.ws.bytes > maxWSBytes {
		t.Fatalf("%d bytes kept", a.ws.bytes)
	}
	if got, _ := a.GetWSFrames(1, 0); len(got.Frames) != maxWSFrames {
		t.Fatal("the small connection shouldn't have lost frames")
	}

	// Closed connections go first.
	s := newWSStore()
	for id := range int64(maxWSSessions) {
		s.onOpen(id, "h", "ws://h/")
	}
	s.onClose(7, "", "")
	s.onOpen(1000, "h", "ws://h/")
	if len(s.List()) != maxWSSessions || s.byID[7] != nil || s.byID[0] == nil {
		t.Fatal("the closed connection should have made room")
	}
	s.onOpen(1001, "h", "ws://h/")
	if len(s.List()) != maxWSSessions || s.byID[0] != nil {
		t.Fatal("the oldest connection should have made room")
	}
}

func TestWSStoreSavedAndRestored(t *testing.T) {
	s := newWSStore()
	s.onOpen(3, "x", "wss://x/")
	s.onFrame(3, "x", "wss://x/", text("client->server", "hello"))
	s.onFrame(3, "x", "wss://x/", proxy.WSFrame{Direction: "server->client", Opcode: proxy.WSOpPing, Payload: []byte{1}})
	saved := s.save()
	s.Clear()
	if len(s.List()) != 0 || s.bytes != 0 {
		t.Fatal("not empty after Clear")
	}
	s.onFrame(3, "x", "wss://x/", text("client->server", "after"))
	if len(s.List()) != 1 {
		t.Fatal("a connection that is still open belongs in the log again")
	}
	s.restore(saved)
	got, ok := s.framesAfter(3, 0)
	if !ok || len(got.Frames) != 2 || got.Session.Open || got.Frames[0].Preview != "hello" || got.Frames[1].Opcode != "ping" {
		t.Fatalf("restored %+v", got)
	}
	if again := s.save(); len(again) != 1 || len(again[0].Frames) != 2 || again[0].Frames[1].Opcode != (project.WebSocketFrame{Opcode: "ping"}).Opcode {
		t.Fatalf("saved again: %+v", again)
	}
}
