package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
)

// maxDecodedBytes caps what a compressed body may unpack to. A 1 MB response
// can otherwise claim a gigabyte of memory. Tests lower it.
var maxDecodedBytes = 64 << 20

// DecodeBody returns a human-readable form of body given the message headers,
// transparently undoing Content-Encoding when it recognises the scheme
// (gzip, deflate). It returns the decoded bytes and the encoding that was
// removed; when nothing is decoded it returns the original body and "". A body
// that was cut short, or unpacks to more than maxDecodedBytes, is decoded as
// far as it goes.
//
// This is display-only: the proxy always forwards the original on-the-wire
// bytes untouched. Encodings it cannot handle (e.g. br, zstd) are left as-is;
// LimitAcceptEncoding keeps servers from choosing them.
func DecodeBody(headers http.Header, body []byte) (decoded []byte, encoding string) {
	decoded, encoding, _ = decodeBody(headers, body)
	return decoded, encoding
}

// decodeBody is DecodeBody that also reports whether decoded is all of it.
func decodeBody(headers http.Header, body []byte) (decoded []byte, encoding string, whole bool) {
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	if enc == "" || len(body) == 0 {
		return body, "", true
	}
	switch enc {
	case "gzip", "x-gzip":
		if r, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			if out, whole, ok := LimitDecoded(r); ok {
				return out, enc, whole
			}
		}
	case "deflate":
		// Prefer zlib-wrapped (the spec), fall back to a raw DEFLATE stream
		// which some servers send instead.
		if r, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			if out, whole, ok := LimitDecoded(r); ok {
				return out, enc, whole
			}
		}
		if out, whole, ok := LimitDecoded(flate.NewReader(bytes.NewReader(body))); ok {
			return out, enc, whole
		}
	}
	return body, "", true
}

// LimitDecoded reads a decompressor, stopping at maxDecodedBytes. ok is false
// if the data isn't in its format; whole is false if the output is only the
// beginning, because it is too large or the input ends early.
func LimitDecoded(r io.Reader) (out []byte, whole, ok bool) {
	out, err := io.ReadAll(io.LimitReader(r, int64(maxDecodedBytes)+1))
	if len(out) > maxDecodedBytes {
		return out[:maxDecodedBytes], false, true
	}
	if err != nil {
		return out, false, errors.Is(err, io.ErrUnexpectedEOF) && len(out) > 0
	}
	return out, true, true
}

// decodable are the content codings DecodeBody can undo.
var decodable = map[string]bool{"gzip": true, "x-gzip": true, "deflate": true, "identity": true}

// LimitAcceptEncoding drops the codings DecodeBody can't undo (br, zstd, *) from
// an Accept-Encoding header, so servers answer in a form Kanca can show, search
// and scan. Browsers ask for br and zstd, and CDNs such as Cloudflare use them,
// which left captured bodies unreadable. It reports whether h changed.
func LimitAcceptEncoding(h http.Header) bool {
	values := h.Values("Accept-Encoding")
	if len(values) == 0 {
		return false
	}
	var keep []string
	changed := false
	for _, line := range values {
		for _, part := range strings.Split(line, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			name, _, _ := strings.Cut(tok, ";")
			if decodable[strings.ToLower(strings.TrimSpace(name))] {
				keep = append(keep, tok)
			} else {
				changed = true
			}
		}
	}
	if !changed {
		return false
	}
	if len(keep) == 0 {
		keep = []string{"identity"}
	}
	h.Set("Accept-Encoding", strings.Join(keep, ", "))
	return true
}

// DecodedBody is m's body with any Content-Encoding DecodeBody understands
// undone, for code that inspects content (scanners, searches, grep).
func (m Message) DecodedBody() []byte {
	body, _ := DecodeBody(m.Headers, m.Body)
	return body
}
