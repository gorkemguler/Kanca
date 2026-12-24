package main

import (
	"bytes"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gorkemguler/kanca/internal/proxy"
	"github.com/gorkemguler/kanca/internal/rawtext"
)

// FlowView is a JSON-friendly projection of a proxy.Flow with the messages as
// text: the request to edit and send again, the response to read (see rawtext).
type FlowView struct {
	ID          int64             `json:"id"`
	Scheme      string            `json:"scheme"`
	Method      string            `json:"method"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	URL         string            `json:"url"`
	StatusCode  int               `json:"statusCode"`
	DurationMs  int64             `json:"durationMs"`
	Error       string            `json:"error,omitempty"`
	ReqHeaders  map[string]string `json:"reqHeaders"`
	RespHeaders map[string]string `json:"respHeaders"`
	RequestRaw  string            `json:"requestRaw"`
	ResponseRaw string            `json:"responseRaw"`
	RespLength  int               `json:"respLength"`
	MIME        string            `json:"mime"`
	// RespEncoding names the Content-Encoding that was transparently decoded
	// for display (e.g. "gzip"); empty when the body was shown verbatim.
	RespEncoding string `json:"respEncoding,omitempty"`
	// InProgress reports that the response hasn't arrived completely yet.
	InProgress bool `json:"inProgress,omitempty"`
	// ReqTruncated and RespTruncated report that only the beginning of a very
	// large body was kept.
	ReqTruncated  bool `json:"reqTruncated,omitempty"`
	RespTruncated bool `json:"respTruncated,omitempty"`
	// Comment and Highlight are the user's note and colour, or the mark of the
	// tool that sent the request.
	Comment   string `json:"comment,omitempty"`
	Highlight string `json:"highlight,omitempty"`
}

func (a *App) toFlowView(f *proxy.Flow) *FlowView {
	resp, enc := displayResponse(f)
	return &FlowView{
		ID:           f.ID,
		Scheme:       f.Scheme,
		Method:       f.Method,
		Host:         f.Host,
		Path:         f.Path,
		URL:          f.URL,
		StatusCode:   f.StatusCode,
		DurationMs:   f.Duration,
		Error:        f.Error,
		ReqHeaders:   flatten(f.Request.Headers),
		RespHeaders:  flatten(f.Response.Headers),
		RequestRaw:   a.text.Encode(f.Request.Raw),
		ResponseRaw:  rawtext.View(resp),
		RespLength:   len(f.Response.Body),
		MIME:         mimeOf(f.Response.Headers),
		RespEncoding: enc,
		InProgress:   f.InProgress,
		ReqTruncated: f.Request.Truncated, RespTruncated: f.Response.Truncated,
		Comment: f.Comment, Highlight: f.Highlight,
	}
}

// displayResponse returns the response as it is shown in the UI: a compressed
// body is unpacked and one in another character set turned into UTF-8. When it
// unpacks, it drops the Content-Encoding header and rewrites Content-Length to
// match, preserving the original header order otherwise. The proxy still
// forwards the untouched on-the-wire bytes; this affects display only.
func displayResponse(f *proxy.Flow) (raw []byte, encoding string) {
	head := f.Response.Raw[:len(f.Response.Raw)-len(f.Response.Body)]
	body, enc := decodeForDisplay(f.Response.Headers, f.Response.Body)
	if enc != "" {
		var out bytes.Buffer
		for _, line := range bytes.SplitAfter(head, []byte("\r\n")) {
			lower := strings.ToLower(string(line))
			switch {
			case strings.HasPrefix(lower, "content-encoding:"):
			case strings.HasPrefix(lower, "content-length:"):
				out.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
			default:
				out.Write(line)
			}
		}
		head = out.Bytes()
	}
	return slices.Concat(head, toUTF8(f.Response.Headers, body)), enc
}

func flatten(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[k] = strings.Join(vs, ", ")
	}
	return out
}

func mimeOf(h http.Header) string {
	ct := h.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		return strings.TrimSpace(ct[:i])
	}
	return ct
}
