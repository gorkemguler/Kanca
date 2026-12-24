package main

import (
	"bytes"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"golang.org/x/net/html/charset"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// decodeForDisplay decodes a response body for display. It delegates gzip and
// deflate to the dependency-free core (proxy.DecodeBody) and additionally
// handles brotli ("br") here, so the core module stays stdlib-only while the
// desktop app can still render brotli-compressed responses (common on modern
// sites) as readable text.
func decodeForDisplay(headers http.Header, body []byte) (decoded []byte, encoding string) {
	if out, enc := proxy.DecodeBody(headers, body); enc != "" {
		return out, enc
	}
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	if (enc == "br" || enc == "brotli") && len(body) > 0 {
		if out, _, ok := proxy.LimitDecoded(brotli.NewReader(bytes.NewReader(body))); ok {
			return out, "br"
		}
	}
	return body, ""
}

// toUTF8 converts text in another character set, such as the windows-1254 of
// older Turkish sites, which its headers or the page itself name.
func toUTF8(headers http.Header, body []byte) []byte {
	contentType := strings.ToLower(headers.Get("Content-Type"))
	if utf8.Valid(body) || !strings.HasPrefix(contentType, "text/") && !strings.Contains(contentType, "xml") &&
		!strings.Contains(contentType, "json") && !strings.Contains(contentType, "javascript") {
		return body
	}
	enc, _, _ := charset.DetermineEncoding(body, contentType)
	if out, err := enc.NewDecoder().Bytes(body); err == nil {
		return out
	}
	return body
}
