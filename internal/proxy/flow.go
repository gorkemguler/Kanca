package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// maxBodyBytes caps how much of a single message body the proxy buffers for
// inspection. Beyond it the body is truncated and captureBody reports
// errBodyTooLarge so the flow is marked instead of silently ballooning memory.
const maxBodyBytes = 64 << 20

// errBodyTooLarge reports a body that exceeded maxBodyBytes; the returned
// bytes hold the first maxBodyBytes.
var errBodyTooLarge = errors.New("proxy: message body exceeds 64 MiB, truncated")

// Flow captures a single request/response transaction observed by the proxy.
// It is the unit of data shared across the history log, the repeater and the
// intruder. A Flow is a plain value container; capturing code fills it and
// downstream consumers read it.
type Flow struct {
	ID       int64     `json:"id"`
	Scheme   string    `json:"scheme"` // "http" or "https"
	Method   string    `json:"method"`
	Host     string    `json:"host"` // authority, e.g. example.com:443
	Path     string    `json:"path"` // path + raw query
	URL      string    `json:"url"`  // full reconstructed URL
	Started  time.Time `json:"started"`
	Duration int64     `json:"durationMs"`

	Request  Message `json:"request"`
	Response Message `json:"response"`

	// StatusCode is duplicated out of Response for cheap list rendering.
	StatusCode int `json:"statusCode"`
	// Error holds a transport-level failure message, if the round trip failed.
	Error string `json:"error,omitempty"`
	// InProgress reports that the transaction is still running: the response
	// hasn't arrived, or not all of it (a download, an event stream). The same
	// ID is reported again as it grows and once it is complete.
	InProgress bool `json:"inProgress,omitempty"`
	// Comment and Highlight are user annotations set from the UI, or the mark
	// of the tool that sent the request.
	Comment   string `json:"comment,omitempty"`
	Highlight string `json:"highlight,omitempty"`
}

// The Highlight of requests that a tool sent rather than the user's browser.
const (
	ByAI     = "ai"
	BySpider = "spider"
)

// Message is a serialisable snapshot of one side of a transaction.
type Message struct {
	// Raw is the complete message (start line + headers + CRLF + body) as
	// bytes. It is the source of truth the repeater edits and resends.
	Raw     []byte      `json:"-"`
	Headers http.Header `json:"headers"`
	// Body is the payload. It shares memory with Raw; neither may be modified.
	Body []byte `json:"-"`
	// ContentLength is the declared length; -1 when unknown.
	ContentLength int64 `json:"contentLength"`
	// Truncated reports that Body isn't the whole payload: it is over
	// maxBodyBytes, of which only the snapshot is cut (the message is still
	// forwarded in full), or the client left before it had all arrived.
	Truncated bool `json:"truncated,omitempty"`
}

// newMessage describes raw, a message that ends in a body of bodyLen bytes.
func newMessage(raw []byte, bodyLen int, headers http.Header, contentLength int64, truncated bool) Message {
	return Message{
		Raw: raw, Headers: headers, Body: raw[len(raw)-bodyLen:],
		ContentLength: contentLength, Truncated: truncated,
	}
}

// BodyString returns the body as text for display. Callers that need to know
// whether the payload is printable should inspect the content type first.
func (m Message) BodyString() string { return string(m.Body) }

// DecodedBodyString is DecodedBody as a string.
func (m Message) DecodedBodyString() string { return string(m.DecodedBody()) }

var flowSeq int64

// nextFlowID hands out process-unique, monotonically increasing flow IDs.
func nextFlowID() int64 { return atomic.AddInt64(&flowSeq, 1) }

// ReserveFlowIDs makes room for saved flows whose IDs run from first to last.
// It returns what to add to them so that no flow of this process has, or will
// get, the same ID: 0 as long as those IDs weren't used yet.
func ReserveFlowIDs(first, last int64) int64 {
	for {
		used := atomic.LoadInt64(&flowSeq)
		shift := max(0, used+1-first)
		if atomic.CompareAndSwapInt64(&flowSeq, used, last+shift) {
			return shift
		}
	}
}

// captureBody buffers at most maxBodyBytes for inspection and leaves a reader
// in place that replays the complete body, so callers can still forward the
// message downstream. A nil body yields an empty slice. Bodies larger than
// maxBodyBytes return the stored prefix plus errBodyTooLarge; the replacement
// reader serves the prefix followed by the rest of the original stream, so
// forwarding is never shortened.
func captureBody(rc *io.ReadCloser) ([]byte, error) {
	if rc == nil || *rc == nil || *rc == http.NoBody {
		return []byte{}, nil
	}
	head, err := io.ReadAll(io.LimitReader(*rc, maxBodyBytes+1))
	if err != nil {
		// A read error makes the rest of the stream unusable, but leave a
		// readable (partial) body rather than a closed one.
		_ = (*rc).Close()
		*rc = bufferedBody(head)
		return head, err
	}
	if len(head) > maxBodyBytes {
		original := *rc
		*rc = replayReadCloser{
			Reader: io.MultiReader(bytes.NewReader(head), original),
			Closer: original,
		}
		return head[:maxBodyBytes], errBodyTooLarge
	}
	_ = (*rc).Close()
	*rc = bufferedBody(head)
	return head, nil
}

// bufferedBody returns a body that serves b. An empty one is http.NoBody: that
// is how net/http knows there is nothing to send, where it would announce any
// other reader as a chunked body and refuse to retry on a fresh connection.
func bufferedBody(b []byte) io.ReadCloser {
	if len(b) == 0 {
		return http.NoBody
	}
	return io.NopCloser(bytes.NewReader(b))
}

// replayReadCloser replays a buffered prefix and then continues with the
// original stream, closing it once the caller is done.
type replayReadCloser struct {
	io.Reader
	io.Closer
}
