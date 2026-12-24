package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// hopByHopHeaders are connection-scoped and must not be forwarded to the
// upstream server or back to the client verbatim.
var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// requestToRaw serialises req into on-the-wire HTTP/1.1 bytes using origin
// form (the request line carries only the path). body is the already-buffered
// request body. The result is what the interceptor exposes for editing.
func requestToRaw(req *http.Request, body []byte) []byte {
	return requestWithTarget(req, req.URL.RequestURI(), body)
}

// requestWithTarget is requestToRaw with the request target given as text,
// which a parsed URL doesn't always reproduce.
func requestWithTarget(req *http.Request, target string, body []byte) []byte {
	if target == "" {
		target = "/"
	}
	n := int64(len(body))
	if n == 0 && !announcesEmptyBody(req.Method) {
		n = -1
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, target)
	// Host header first for readability, mirroring how servers expect it.
	fmt.Fprintf(&b, "Host: %s\r\n", req.Host)
	writeHeaders(&b, req.Header, n, isWebSocketUpgrade(req.Header))
	return joinMessage(b.Bytes(), body)
}

// announcesEmptyBody reports whether a request without a body still says so
// with "Content-Length: 0", as net/http does for methods that usually have one.
func announcesEmptyBody(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

// responseToRaw serialises resp into on-the-wire bytes for display/editing.
func responseToRaw(resp *http.Response, body []byte) []byte {
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	n := int64(len(body))
	if bodyless(requestMethod(resp), resp.StatusCode) {
		// The length describes the body a GET would have returned.
		n = declaredLength(resp.Header)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s\r\n", proto, statusLine(resp))
	writeHeaders(&b, resp.Header, n, resp.StatusCode == http.StatusSwitchingProtocols)
	return joinMessage(b.Bytes(), body)
}

// joinMessage puts a head (start line and headers) and a body together in a
// slice of exactly that size, since recorded messages are kept for long.
func joinMessage(head, body []byte) []byte {
	raw := make([]byte, 0, len(head)+2+len(body))
	raw = append(raw, head...)
	raw = append(raw, '\r', '\n')
	return append(raw, body...)
}

// statusLine is the status code and reason, e.g. "404 Not Found".
func statusLine(resp *http.Response) string {
	if resp.Status != "" {
		return resp.Status
	}
	return strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
}

func requestMethod(resp *http.Response) string {
	if resp.Request == nil {
		return ""
	}
	return resp.Request.Method
}

// bodyless reports whether a response never has a body, whatever its headers
// say (RFC 9112 §6.3).
func bodyless(method string, status int) bool {
	return method == http.MethodHead || status/100 == 1 || status == http.StatusNoContent || status == http.StatusNotModified
}

// declaredLength is h's Content-Length, or -1 without a usable one.
func declaredLength(h http.Header) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(h.Get("Content-Length")), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// writeHeaders writes h sorted by name — the order Go's HTTP client and server
// put on the wire — so a message renders identically every time and what the
// UI shows matches what is sent. Content-Length is written as n, or left out
// if n is negative. upgrade keeps the headers that ask for, or confirm, a
// WebSocket.
func writeHeaders(b *bytes.Buffer, h http.Header, n int64, upgrade bool) {
	keys := make([]string, 0, len(h))
	for key := range h {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		vals := h[key]
		if key == "Host" {
			continue // written explicitly by the caller
		}
		name := http.CanonicalHeaderKey(key)
		if upgrade && (name == "Connection" || name == "Upgrade") {
			if name == "Connection" {
				vals = []string{"Upgrade"}
			}
		} else if _, hop := hopByHopHeaders[name]; hop {
			continue
		}
		if name == "Content-Length" {
			continue // recomputed below to match the actual body
		}
		for _, v := range vals {
			fmt.Fprintf(b, "%s: %s\r\n", key, v)
		}
	}
	if n >= 0 {
		fmt.Fprintf(b, "Content-Length: %d\r\n", n)
	}
}

// splitMessage divides a raw message at its first blank line. head always ends
// with its last line's line ending.
func splitMessage(raw []byte) (head, body []byte) {
	crlf := bytes.Index(raw, []byte("\r\n\r\n"))
	lf := bytes.Index(raw, []byte("\n\n"))
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return raw[:crlf+2], raw[crlf+4:]
	case lf >= 0:
		return raw[:lf+1], raw[lf+2:]
	case !bytes.HasSuffix(raw, []byte("\n")):
		return append(raw[:len(raw):len(raw)], '\r', '\n'), nil
	}
	return raw, nil
}

// splitRequestLine takes a request line apart. The target is everything
// between the method and the protocol, spaces included: whether it is a valid
// one is for the server to say.
func splitRequestLine(line string) (method, target, proto string, ok bool) {
	line = strings.TrimRight(line, "\r\n")
	method, rest, ok := strings.Cut(line, " ")
	i := strings.LastIndexByte(rest, ' ')
	if !ok || method == "" || i <= 0 || !strings.HasPrefix(rest[i+1:], "HTTP/") {
		return "", "", "", false
	}
	return method, rest[:i], rest[i+1:], true
}

// parsableTarget returns target if net/http accepts it on a request line, or
// else a stand-in for the same server: it refuses what it can't parse as a URL,
// such as /100%, though servers don't.
func parsableTarget(target string) string {
	if _, err := url.ParseRequestURI(target); err == nil && !strings.Contains(target, " ") {
		return target
	}
	if i := strings.Index(target, "://"); i > 0 && target[0] != '/' {
		authority := target[i+3:]
		if j := strings.IndexAny(authority, "/?#"); j >= 0 {
			authority = authority[:j]
		}
		return target[:i+3] + authority + "/"
	}
	return "/"
}

// originForm returns the path and query of a request target. A request made to
// a proxy names the whole URL; the server is sent only this part.
func originForm(target string) string {
	i := strings.Index(target, "://")
	if i <= 0 || target[0] == '/' {
		return target
	}
	rest := target[i+3:]
	j := strings.IndexAny(rest, "/?")
	switch {
	case j < 0:
		return "/"
	case rest[j] == '?':
		return "/" + rest[j:]
	}
	return rest[j:]
}

var errRequestLine = errors.New(`proxy: the first line must look like "GET /path HTTP/1.1"`)

// parseRawRequest parses possibly user-edited raw bytes into a request for
// scheme://host, and returns the request target as it was written. host is
// where the request goes; its Host header is sent along but doesn't change
// that, so a forged one can be tried on the server it is meant for. The body is
// everything after the headers, whatever Content-Length says.
func parseRawRequest(raw []byte, scheme, host string) (*http.Request, string, error) {
	head, body := splitMessage(raw)
	line, headers := head, []byte(nil)
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		line, headers = head[:i+1], head[i+1:]
	}
	method, target, proto, ok := splitRequestLine(string(line))
	if !ok {
		return nil, "", errRequestLine
	}
	if strings.HasPrefix(proto, "HTTP/2") || strings.HasPrefix(proto, "HTTP/3") {
		// Requests copied from other tools say so, but HTTP/1.1 is what is spoken.
		proto = "HTTP/1.1"
	}
	parsed := parsableTarget(target)
	req, err := http.ReadRequest(bufio.NewReader(io.MultiReader(
		strings.NewReader(method+" "+parsed+" "+proto+"\r\n"),
		bytes.NewReader(headers), strings.NewReader("\r\n"), bytes.NewReader(body))))
	if err != nil {
		return nil, "", fmt.Errorf("proxy: parse edited request: %w", err)
	}
	if len(req.TransferEncoding) == 0 {
		req.Body, req.ContentLength = bufferedBody(body), int64(len(body))
	}
	u := req.URL
	req.URL = &url.URL{Scheme: scheme, Host: host, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery, ForceQuery: u.ForceQuery}
	if parsed != target {
		// Not a URL, but callers that show or change parameters need its parts.
		path, query, found := strings.Cut(originForm(target), "?")
		req.URL.Path, req.URL.RawPath, req.URL.RawQuery, req.URL.ForceQuery = path, "", query, found && query == ""
	}
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	req.RequestURI = "" // must be cleared for client-side requests
	if v, ok := headerLine(headers, "Host"); ok {
		// net/http prefers the host of an absolute request target.
		req.Host = v
	}
	if req.Host == "" {
		req.Host = host
	}
	return req, target, nil
}

// rawToRequest is parseRawRequest for callers that work with the parsed URL.
func rawToRequest(raw []byte, scheme, host string) (*http.Request, error) {
	req, _, err := parseRawRequest(raw, scheme, host)
	return req, err
}

// headerLine returns the first value of a header in a raw header block.
func headerLine(headers []byte, name string) (string, bool) {
	for _, line := range strings.Split(string(headers), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// rawToResponse parses raw bytes back into a response associated with req. As
// for requests, the body is everything after the headers.
func rawToResponse(raw []byte, req *http.Request) (*http.Response, error) {
	head, body := splitMessage(raw)
	resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(
		bytes.NewReader(head), strings.NewReader("\r\n"), bytes.NewReader(body))), req)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse edited response: %w", err)
	}
	if len(resp.TransferEncoding) == 0 && !bodyless(requestMethod(resp), resp.StatusCode) {
		resp.Body, resp.ContentLength = bufferedBody(body), int64(len(body))
	}
	return resp, nil
}

// exactURL returns a URL for scheme://authority that makes net/http put target
// on the request line byte for byte. Parsed and encoded again, some targets
// change: /a%2Fb|c would arrive as /a/b%7Cc.
func exactURL(scheme, authority, target string) *url.URL {
	u := &url.URL{Scheme: scheme, Host: authority, Opaque: target}
	if strings.HasPrefix(target, "//") {
		// An opaque value that starts with // is sent with the scheme in front.
		if p, err := url.ParseRequestURI(target); err == nil {
			u.Opaque, u.Path, u.RawPath, u.RawQuery, u.ForceQuery = "", p.Path, p.RawPath, p.RawQuery, p.ForceQuery
		}
	}
	return u
}

// stripHopByHop removes connection-scoped headers from h in place.
func stripHopByHop(h http.Header) {
	// Honour any hop-by-hop headers named in the Connection header too.
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for name := range hopByHopHeaders {
		h.Del(name)
	}
}
