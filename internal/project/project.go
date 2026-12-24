// Package project persists and restores a working session — captured flows and
// WebSocket messages, repeater tabs, match-and-replace rules, scanner findings
// and scope — as a single JSON file so an assessment can be saved and reopened
// later.
package project

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rules"
	"github.com/gorkemguler/kanca/internal/safefile"
	"github.com/gorkemguler/kanca/internal/scanner"
)

// ProjectVersion is stamped into every new file by Save.
const ProjectVersion = "1"

// maxProjectBytes caps both how much of a project file is read before
// parsing and how much Save will write, so a runaway session cannot create a
// file that this application can no longer open. It has room for everything the
// desktop app keeps in memory.
const maxProjectBytes int64 = 2 << 30

// versionRe accepts the 0.x/1.x lineage Kanca writes (empty for very old
// files, "1.0", app versions like "0.3.1", "1" for new files). A newer major
// ("2", "10.0") fails loudly so a foreign or future format never loads
// half-wrong.
var versionRe = regexp.MustCompile(`^(0|[01])(\.[0-9]+)*$`)

// File is the on-disk project structure. Byte fields (raw messages, bodies)
// marshal as base64 strings via encoding/json, so the file is plain JSON.
type File struct {
	Version    string            `json:"version"`
	SavedAt    time.Time         `json:"savedAt"`
	Rules      []rules.Rule      `json:"rules"`
	Findings   []scanner.Finding `json:"findings"`
	ScopeOn    bool              `json:"scopeEnabled"`
	ScopeHosts []string          `json:"scopeHosts"`
	// Repeater and WebSockets are missing from files of older versions.
	Repeater   []RepeaterTab `json:"repeater,omitempty"`
	WebSockets []WebSocket   `json:"webSockets,omitempty"`
	// Flows has to stay the last field; see write.
	Flows []FlowDTO `json:"flows"`
}

// RepeaterTab is a request being worked on in the repeater.
type RepeaterTab struct {
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Raw    []byte `json:"raw"`
}

// WebSocket is a captured WebSocket connection. Its ID is that of the flow
// that opened it.
type WebSocket struct {
	ID       int64            `json:"id"`
	Host     string           `json:"host"`
	URL      string           `json:"url"`
	OpenedAt time.Time        `json:"openedAt"`
	ClosedAt time.Time        `json:"closedAt,omitzero"`
	Frames   []WebSocketFrame `json:"frames"`
}

// WebSocketFrame is one frame that crossed a WebSocket.
type WebSocketFrame struct {
	Direction string    `json:"direction"`
	Opcode    string    `json:"opcode"`
	Final     bool      `json:"final"`
	Masked    bool      `json:"masked,omitempty"`
	At        time.Time `json:"at"`
	Payload   []byte    `json:"payload"`
}

// FlowDTO is a fully serialisable projection of a proxy.Flow (whose raw/body
// fields are excluded from its own JSON encoding).
type FlowDTO struct {
	ID          int64       `json:"id"`
	Scheme      string      `json:"scheme"`
	Method      string      `json:"method"`
	Host        string      `json:"host"`
	Path        string      `json:"path"`
	URL         string      `json:"url"`
	StatusCode  int         `json:"statusCode"`
	DurationMs  int64       `json:"durationMs"`
	Error       string      `json:"error,omitempty"`
	Started     time.Time   `json:"started"`
	Comment     string      `json:"comment,omitempty"`
	Highlight   string      `json:"highlight,omitempty"`
	ReqHeaders  http.Header `json:"reqHeaders"`
	RespHeaders http.Header `json:"respHeaders"`
	ReqRaw      []byte      `json:"reqRaw"`
	ReqBody     []byte      `json:"reqBody,omitempty"`
	RespRaw     []byte      `json:"respRaw"`
	RespBody    []byte      `json:"respBody,omitempty"`
	// ReqTruncated/RespTruncated mirror proxy.Message.Truncated: the stored
	// snapshot was capped, not the forwarded message.
	ReqTruncated  bool `json:"reqTruncated,omitempty"`
	RespTruncated bool `json:"respTruncated,omitempty"`
}

// FromFlow projects a live flow into a serialisable DTO. A body that is
// already a suffix of Raw is stored once, as raw, and rebuilt by ToFlow; this
// roughly halves the size of a saved session without changing what loads.
func FromFlow(f *proxy.Flow) FlowDTO {
	reqRaw, reqBody := dedupeBody(f.Request.Raw, f.Request.Body)
	respRaw, respBody := dedupeBody(f.Response.Raw, f.Response.Body)
	return FlowDTO{
		ID: f.ID, Scheme: f.Scheme, Method: f.Method, Host: f.Host,
		Path: f.Path, URL: f.URL, StatusCode: f.StatusCode,
		DurationMs: f.Duration, Error: f.Error, Started: f.Started,
		Comment: f.Comment, Highlight: f.Highlight,
		ReqHeaders: f.Request.Headers, RespHeaders: f.Response.Headers,
		ReqRaw: reqRaw, ReqBody: reqBody,
		RespRaw: respRaw, RespBody: respBody,
		ReqTruncated: f.Request.Truncated, RespTruncated: f.Response.Truncated || f.InProgress,
	}
}

// dedupeBody returns body as nil when raw already ends with exactly that
// body, so the file stores the payload once.
func dedupeBody(raw, body []byte) ([]byte, []byte) {
	if len(raw) == 0 || len(body) == 0 {
		return raw, body
	}
	if got, ok := splitBody(raw); ok && bytes.Equal(got, body) {
		return raw, nil
	}
	return raw, body
}

// splitBody returns the payload after the first blank line of a raw HTTP
// message. ok is false when raw has no header terminator.
func splitBody(raw []byte) ([]byte, bool) {
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i < 0 {
		return nil, false
	}
	return raw[i+4:], true
}

// joinBody restores a body omitted by dedupeBody.
func joinBody(raw, body []byte) []byte {
	if body != nil || len(raw) == 0 {
		return body
	}
	if got, ok := splitBody(raw); ok {
		return got
	}
	return body
}

// ToFlow rebuilds a flow suitable for display from a DTO.
func (d FlowDTO) ToFlow() *proxy.Flow {
	reqH := d.ReqHeaders
	if reqH == nil {
		reqH = http.Header{}
	}
	respH := d.RespHeaders
	if respH == nil {
		respH = http.Header{}
	}
	reqBody := joinBody(d.ReqRaw, d.ReqBody)
	respBody := joinBody(d.RespRaw, d.RespBody)
	return &proxy.Flow{
		ID: d.ID, Scheme: d.Scheme, Method: d.Method, Host: d.Host,
		Path: d.Path, URL: d.URL, StatusCode: d.StatusCode,
		Duration: d.DurationMs, Error: d.Error, Started: d.Started,
		Comment: d.Comment, Highlight: d.Highlight,
		Request: proxy.Message{
			Raw: d.ReqRaw, Headers: reqH, Body: reqBody,
			ContentLength: int64(len(reqBody)),
			Truncated:     d.ReqTruncated,
		},
		Response: proxy.Message{
			Raw: d.RespRaw, Headers: respH, Body: respBody,
			ContentLength: int64(len(respBody)),
			Truncated:     d.RespTruncated,
		},
	}
}

// Flows rebuilds every stored flow.
func (f File) FlowList() []*proxy.Flow {
	out := make([]*proxy.Flow, 0, len(f.Flows))
	for _, d := range f.Flows {
		out = append(out, d.ToFlow())
	}
	return out
}

// Save writes f to path as JSON, readable by the current user only. The file is
// capped at maxProjectBytes and replaced atomically, so a crash mid-write cannot
// leave a half-written session behind.
func Save(path string, f File) error {
	return saveTo(path, f, maxProjectBytes)
}

// saveTo is Save with an explicit cap, so tests can exercise the rejection
// path without allocating a project larger than maxProjectBytes.
func saveTo(path string, f File, limit int64) error {
	f.SavedAt = time.Now()
	if f.Version == "" {
		f.Version = ProjectVersion
	}
	err := safefile.WriteWith(path, func(w io.Writer) error {
		return f.write(&cappedWriter{w: w, left: limit})
	})
	if errors.Is(err, errTooLarge) {
		return fmt.Errorf("project: the session exceeds %d bytes; clear the history and retry", limit)
	}
	if err != nil {
		return fmt.Errorf("project: write %s: %w", path, err)
	}
	return nil
}

// write encodes f one flow at a time: a session can take so much memory that
// there is no room for a second copy of it.
func (f File) write(w io.Writer) error {
	flows := f.Flows
	f.Flows = nil
	rest, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	rest, ok := bytes.CutSuffix(rest, []byte("null\n}"))
	if !ok {
		return errors.New("flows isn't the last field")
	}
	if _, err := w.Write(append(rest, '[')); err != nil {
		return err
	}
	for i, d := range flows {
		data, err := json.Marshal(d)
		if err != nil {
			return err
		}
		if i > 0 {
			data = append([]byte(",\n"), data...)
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]\n}\n")
	return err
}

var errTooLarge = errors.New("too large")

// cappedWriter fails once more than left bytes were written.
type cappedWriter struct {
	w    io.Writer
	left int64
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.left -= int64(len(p)); c.left < 0 {
		return 0, errTooLarge
	}
	return c.w.Write(p)
}

// read decodes what write wrote, one flow at a time too.
func read(r io.Reader) (File, error) {
	var f File
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil {
		return f, err
	} else if t != json.Delim('{') {
		return f, errors.New("not a project file")
	}
	var flows []FlowDTO
	rest := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return f, err
		}
		if key, _ := t.(string); key != "flows" {
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return f, err
			}
			rest[key] = value
			continue
		}
		switch t, err := dec.Token(); {
		case err != nil:
			return f, err
		case t == nil:
			continue
		case t != json.Delim('['):
			return f, errors.New("flows isn't a list")
		}
		for dec.More() {
			var d FlowDTO
			if err := dec.Decode(&d); err != nil {
				return f, err
			}
			flows = append(flows, d)
		}
		if _, err := dec.Token(); err != nil {
			return f, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return f, err
	}
	data, err := json.Marshal(rest)
	if err != nil {
		return f, err
	}
	err = json.Unmarshal(data, &f)
	f.Flows = flows
	return f, err
}

// Load reads and parses a project file from path. Files larger than
// maxProjectBytes are rejected instead of partially parsed.
func Load(path string) (File, error) {
	var f File
	info, err := os.Stat(path)
	if err != nil {
		return f, fmt.Errorf("project: read %s: %w", path, err)
	}
	if info.Size() > maxProjectBytes {
		return f, fmt.Errorf("project: %s is %d bytes, exceeds %d", path, info.Size(), maxProjectBytes)
	}
	fh, err := os.Open(path)
	if err != nil {
		return f, fmt.Errorf("project: read %s: %w", path, err)
	}
	defer fh.Close()
	counting := &countReader{r: io.LimitReader(fh, maxProjectBytes+1)}
	if f, err = read(counting); err != nil {
		return f, fmt.Errorf("project: parse %s: %w", path, err)
	}
	if counting.n > maxProjectBytes {
		return f, fmt.Errorf("project: %s exceeds %d bytes", path, maxProjectBytes)
	}
	if f.Version != "" && !versionRe.MatchString(f.Version) {
		return f, fmt.Errorf("project: unsupported version %q", f.Version)
	}
	return f, nil
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
