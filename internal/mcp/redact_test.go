package mcp

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// respond records a response with the given headers and body, and returns what
// an assistant sees of it.
func (fx *fixture) respond(t *testing.T, head, body string, args map[string]any) string {
	t.Helper()
	h := http.Header{}
	for _, line := range strings.Split(head, "\r\n") {
		name, value, _ := strings.Cut(line, ": ")
		h.Add(name, value)
	}
	id := int64(1000 + fx.store.Len())
	fx.store.Add(&proxy.Flow{
		ID: id, Method: "GET", Scheme: "https", Host: "a.test", Path: "/", URL: "https://a.test/", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n" + head + "\r\n\r\n" + body), Headers: h, Body: []byte(body)},
	})
	a := map[string]any{"id": id}
	for k, v := range args {
		a[k] = v
	}
	out, isErr := fx.call(t, "get_flow", a)
	if isErr {
		t.Fatal(out)
	}
	return out
}

func TestSecretsAreMaskedWhereverTheyAre(t *testing.T) {
	const secret = "s3cr3t-8f14e45fceea167a"
	fx := newFixture(t)
	for name, m := range map[string]struct{ head, body string }{
		"JSON":              {"Content-Type: application/json", `{"access_token": "` + secret + `"}`},
		"nested JSON":       {"Content-Type: application/json", `{"data":[{"user":{"apiKey":"` + secret + `"}}]}`},
		"escaped JSON":      {"Content-Type: application/json", `{"token":"` + strings.ReplaceAll(secret, "-", `\u002d`) + `"}`},
		"long JSON":         {"Content-Type: application/json", `{"token":"` + secret + `","items":"` + strings.Repeat("x", 40_000) + `"}`},
		"JSON cut in it":    {"Content-Type: application/json", `{"pad":"` + strings.Repeat("x", defaultMaxBody-60) + `","token":"` + secret + strings.Repeat("y", 100_000) + `"}`},
		"JSON in a page":    {"Content-Type: text/html", `<script>window.cfg = {"accessToken":"` + secret + `"}</script>`},
		"a script":          {"Content-Type: application/javascript", `const authToken = '` + secret + `';`},
		"a hidden field":    {"Content-Type: text/html", `<input type="hidden" name="csrf_token" value="` + secret + `">`},
		"a password field":  {"Content-Type: text/html", `<input value="` + secret + `" id="x" type="password">`},
		"a meta tag":        {"Content-Type: text/html", `<meta name="csrf-token" content="` + secret + `">`},
		"a link":            {"Content-Type: text/html", `<a href="/reset?user=1&amp;token=` + secret + `">reset</a>`},
		"XML":               {"Content-Type: text/xml", `<wsse:Password Type="x">` + secret + `</wsse:Password>`},
		"a multipart body":  {"Content-Type: multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + secret + "\r\n--b--"},
		"a form":            {"Content-Type: application/x-www-form-urlencoded", "user=a&password=" + secret},
		"a redirect":        {"Location: https://a.test/reset?token=" + secret, ""},
		"an OAuth redirect": {"Location: https://a.test/cb#access_token=" + secret + "&state=1", ""},
		"a URL's password":  {"Location: https://user:" + secret + "@a.test/", ""},
		"a cookie":          {"Set-Cookie: sid=" + secret + "; HttpOnly", ""},
		"a JWT in text":     {"Content-Type: text/plain", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig0123"},
	} {
		out := fx.respond(t, m.head, m.body, nil)
		if strings.Contains(out, secret[:12]) || strings.Contains(out, "eyJzdWIi") || !strings.Contains(out, "[[KANCA_SECRET_") {
			t.Errorf("%s: the assistant sees\n%.300s", name, out)
		}
	}
}

// Once a value is known to be secret, it is masked in places that don't say so.
func TestKnownSecretsAreMaskedEverywhere(t *testing.T) {
	const session = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
	fx := newFixture(t)
	fx.respond(t, "Set-Cookie: sid="+session+"\r\nSet-Cookie: lang=english-language\r\nSet-Cookie: home=/account/overview1", "", nil)
	out := fx.respond(t, "Content-Type: text/plain", "debug: request of "+session+" in english-language from /account/overview1", nil)
	if strings.Contains(out, session) {
		t.Errorf("a known session ID is visible:\n%s", out)
	}
	if !strings.Contains(out, "in english-language from /account/overview1") {
		t.Errorf("ordinary text that is also a cookie's value was masked:\n%s", out)
	}
	// One that begins like another isn't cut short.
	b := newSecretBox()
	short, long := b.mask("abcdef123456"), b.mask("abcdef123456789xyz")
	if got := b.maskKnown("abcdef123456789xyz abcdef123456"); got != long+" "+short {
		t.Errorf("got %s", got)
	}
}

// What isn't secret has to arrive as it is: a rewritten number or an escaped
// bracket would mislead the assistant.
func TestMaskingLeavesTheRestAlone(t *testing.T) {
	fx := newFixture(t)
	for head, body := range map[string]string{
		"Content-Type: application/json": `{"z": 12345678901234567890, "author": "Ann", "authorName":"Bo", "a": "<b>x</b>",  "passenger": "Cem"}`,
		"Content-Type: text/html":        `<label>Password: "Enter your password"</label><input name="q" value="shoes"><a href="/x?page=2&sort=name">2</a>`,
		"Location: /next?page=2#top":     "",
	} {
		out := fx.respond(t, head, body, nil)
		if !strings.Contains(out, head+"\r\n\r\n"+body) {
			t.Errorf("changed %s %s into\n%s", head, body, out)
		}
	}
}

func TestTruncationKeepsTextValid(t *testing.T) {
	fx := newFixture(t)
	out := fx.respond(t, "Content-Type: text/plain", strings.Repeat("ş", 100), map[string]any{"max_body_bytes": 5})
	if !strings.HasSuffix(out, "\r\n\r\nşş\n[... truncated, 200 bytes total]") {
		t.Fatalf("got %q", out)
	}
	out = fx.respond(t, "Content-Type: image/png", "\x89PNG\x00\x01", nil)
	if !strings.HasSuffix(out, "[binary body, 6 bytes]") {
		t.Fatalf("got %q", out)
	}
}

// The connection goes to the target, but a server that hosts several sites
// answers for the one the request names.
func TestSendRequestNamesOnlyTargets(t *testing.T) {
	fx := newFixture(t)
	for name, raw := range map[string]string{
		"Host header":   "GET / HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n",
		"second one":    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nhost : elsewhere.example\r\n\r\n",
		"absolute URL":  "GET http://elsewhere.example/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"bare newlines": "GET / HTTP/1.1\nHost: elsewhere.example:80\n\n",
	} {
		out, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http", "host": fx.host})
		if !isErr || !strings.Contains(out, "elsewhere.example, which is not one of the user's targets") {
			t.Errorf("%s: %s", name, out)
		}
	}
	if n := fx.srv.Sent(); n != 0 || len(fx.got) != 0 {
		t.Fatalf("%d requests sent", n)
	}
	raw := fmt.Sprintf("GET http://%s/x HTTP/1.1\r\nHost: %s\r\n\r\n", fx.host, fx.host)
	if out, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http", "host": fx.host}); isErr {
		t.Fatalf("a request that names the target was refused: %s", out)
	}
}

func TestDeleteInDisguiseNeedsThePermissionToo(t *testing.T) {
	fx := newFixture(t)
	for _, raw := range []string{
		"DELETE /x HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: " + fx.host + "\r\nX-HTTP-Method-Override: DELETE\r\n\r\n",
		"POST /x?_method=delete HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: " + fx.host + "\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nid=1&_method=DELETE",
	} {
		if out, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); !isErr || !strings.Contains(out, "DELETE requests are disabled") {
			t.Errorf("%q: %s", raw, out)
		}
	}
	if len(fx.got) != 0 {
		t.Fatal("a request was sent")
	}
}
