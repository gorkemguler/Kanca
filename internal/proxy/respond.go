package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"sync"
)

// reply frames a response body for the client. How the server framed it (as
// chunks, or by closing the connection) was undone when it was read.
type reply struct {
	w       io.Writer
	chunked bool
}

// startReply sends a response's status line and headers.
func (s *session) startReply(req *http.Request, resp *http.Response) (*reply, error) {
	r := &reply{w: s.conn}
	length := resp.ContentLength
	if bodyless(req.Method, resp.StatusCode) {
		length = declaredLength(resp.Header)
		r.w = io.Discard // an edited method can bring a body nobody asked for
	} else if resp.Body == http.NoBody {
		length = 0
	} else if length < 0 {
		if req.ProtoAtLeast(1, 1) {
			r.chunked = true
		} else {
			s.closing = true // the end of the connection is the end of the body
		}
	}
	var head bytes.Buffer
	head.WriteString("HTTP/1.1 " + statusLine(resp) + "\r\n")
	writeHeaders(&head, resp.Header, length, false)
	if r.chunked {
		head.WriteString("Transfer-Encoding: chunked\r\n")
	}
	if s.closing {
		head.WriteString("Connection: close\r\n")
	}
	head.WriteString("\r\n")
	_, err := s.conn.Write(head.Bytes())
	return r, err
}

// A relay buffer leaves room around the data for a chunk's size line and line
// ending, so that a chunk is sent with one write and without copying.
const (
	relaySize  = 32 << 10
	chunkRoom  = 8 // "8000\r\n" fits
	chunkAfter = 2 // "\r\n"
)

var relayBuffers = sync.Pool{New: func() any {
	b := make([]byte, chunkRoom+relaySize+chunkAfter)
	return &b
}}

// replyData is the part of a relay buffer that data is read into.
func replyData(buf []byte) []byte { return buf[chunkRoom : chunkRoom+relaySize] }

// send writes the first n bytes of a relay buffer's data.
func (r *reply) send(buf []byte, n int) error {
	start, end := chunkRoom, chunkRoom+n
	if r.chunked {
		size := strconv.FormatInt(int64(n), 16) + "\r\n"
		start -= len(size)
		copy(buf[start:], size)
		copy(buf[end:], "\r\n")
		end += chunkAfter
	}
	_, err := r.w.Write(buf[start:end])
	return err
}

// end marks the end of the body.
func (r *reply) end() error {
	if !r.chunked {
		return nil
	}
	_, err := io.WriteString(r.w, "0\r\n\r\n")
	return err
}
