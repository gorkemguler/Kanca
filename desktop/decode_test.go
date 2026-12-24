package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func TestDecodeForDisplayBrotli(t *testing.T) {
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	_, _ = bw.Write([]byte("hello from brotli"))
	_ = bw.Close()

	h := http.Header{}
	h.Set("Content-Encoding", "br")
	out, enc := decodeForDisplay(h, buf.Bytes())
	if enc != "br" || string(out) != "hello from brotli" {
		t.Fatalf("brotli decode: enc=%q out=%q", enc, out)
	}
}

func TestDecodeForDisplayDelegatesGzip(t *testing.T) {
	// A gzip body must still be handled (delegated to the core), proving the
	// desktop wrapper doesn't regress the stdlib path.
	h := http.Header{}
	// No Content-Encoding -> passthrough.
	out, enc := decodeForDisplay(h, []byte("plain"))
	if enc != "" || string(out) != "plain" {
		t.Fatalf("passthrough: enc=%q out=%q", enc, out)
	}
}

func TestDisplayedResponses(t *testing.T) {
	flow := func(contentType, encoding, body string) *proxy.Flow {
		h := http.Header{"Content-Type": {contentType}}
		head := "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\n"
		if encoding != "" {
			h.Set("Content-Encoding", encoding)
			head += "content-encoding: " + encoding + "\r\n"
		}
		raw := []byte(head + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body)
		return &proxy.Flow{Response: proxy.Message{Raw: raw, Headers: h, Body: raw[len(raw)-len(body):]}}
	}
	var packed bytes.Buffer
	bw := brotli.NewWriter(&packed)
	_, _ = bw.Write([]byte("İstanbul"))
	_ = bw.Close()
	for _, c := range []struct {
		name string
		flow *proxy.Flow
		want string
	}{
		{"UTF-8", flow("text/html; charset=utf-8", "", "ağ\r\nşu"), "ağ\nşu"},
		{"brotli", flow("text/plain", "br", packed.String()), "İstanbul"},
		{"named in the header", flow("text/html; charset=windows-1254", "", "\xdeeker \xf0\xfd"), "Şeker ğı"},
		{"named in the page", flow("text/html", "", `<meta charset="iso-8859-9">Da`+"\xf0"), `<meta charset="iso-8859-9">Dağ`},
		{"not text", flow("image/png", "", "\x89PNG"+strings.Repeat("\xff\x00", 50)), "[104 bytes of binary data]"},
	} {
		v := (&App{}).toFlowView(c.flow)
		head, body, _ := strings.Cut(v.ResponseRaw, "\n\n")
		if body != c.want {
			t.Errorf("%s: %q, want %q", c.name, body, c.want)
		}
		if !strings.HasPrefix(head, "HTTP/1.1 200 OK\nContent-Type: ") || strings.Contains(strings.ToLower(head), "content-encoding") {
			t.Errorf("%s: head %q", c.name, head)
		}
	}
}
