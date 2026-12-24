package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
)

// isWebSocketUpgrade reports whether h carries the headers of a WebSocket
// handshake request (RFC 6455 §4.1): Connection: Upgrade and
// Upgrade: websocket. Both are checked as comma-separated token lists, since
// browsers may send "Connection: keep-alive, Upgrade".
func isWebSocketUpgrade(h http.Header) bool {
	return headerHasToken(h, "Connection", "upgrade") && strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// pipeAndCapture copies bytes from src to dst one WebSocket frame at a time,
// invoking onFrame for each successfully parsed frame. It always relays every
// byte it manages to read from src, even when a frame fails to parse (a
// truncated read, an oversized length field, or plain non-WebSocket garbage):
// proxying stays byte-transparent regardless of whether capture succeeds. On
// a parse error other than a clean EOF, it stops parsing and falls back to a
// raw io.Copy for the remainder of the stream so the connection is never
// broken by a framing edge case Kanca doesn't understand (e.g. an
// extension it doesn't decode).
func pipeAndCapture(direction string, src io.Reader, dst io.Writer, onFrame func(WSFrame)) {
	for {
		raw, frame, err := readWSFrame(src)
		if len(raw) > 0 {
			if _, werr := dst.Write(raw); werr != nil {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				_, _ = io.Copy(dst, src)
			}
			return
		}
		frame.Direction = direction
		if onFrame != nil {
			onFrame(frame)
		}
	}
}

// bridge connects client and server once the server has accepted a WebSocket,
// and reports the frames that cross until either side closes. The connection is
// used up afterwards.
func (s *session) bridge(resp *http.Response, authority string, rec *recorder) {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || !s.p.setIdle(s.client, true) {
		return
	}
	defer upstream.Close()

	var head bytes.Buffer
	head.WriteString("HTTP/1.1 " + statusLine(resp) + "\r\n")
	writeHeaders(&head, resp.Header, -1, true)
	head.WriteString("\r\n")
	if _, err := s.conn.Write(head.Bytes()); err != nil {
		return
	}

	var onFrame func(WSFrame)
	if rec.emit != nil {
		// The session shares its number and address with the handshake.
		id, url := rec.flow.ID, "ws"+strings.TrimPrefix(rec.flow.URL, "http")
		s.p.emitWSOpen(id, authority, url)
		defer s.p.emitWSClose(id, authority, url)
		onFrame = func(f WSFrame) { s.p.emitWSFrame(id, authority, url, f) }
	}

	// A side that closes ends both directions: the other would otherwise wait
	// forever for a peer that has already left.
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = upstream.Close()
			_ = s.conn.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeBoth()
		defer recoverCallback()
		if s.wait() == nil {
			pipeAndCapture("client->server", s.br, upstream, onFrame)
		}
	}()
	go func() {
		defer wg.Done()
		defer closeBoth()
		defer recoverCallback()
		pipeAndCapture("server->client", upstream, s.conn, onFrame)
	}()
	wg.Wait()
}
