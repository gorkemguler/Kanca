package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func TestMarshalHAR(t *testing.T) {
	reqH := http.Header{}
	reqH.Set("Content-Type", "application/json")
	respH := http.Header{}
	respH.Set("Content-Type", "text/html")
	respH.Set("Location", "/next")

	f := &proxy.Flow{
		ID: 1, Scheme: "https", Method: "POST",
		Host: "api.example.com:443", Path: "/login",
		URL: "https://api.example.com:443/login", StatusCode: 200,
		Duration: 42, Started: time.Unix(1700000000, 0).UTC(),
		Request:  proxy.Message{Headers: reqH, Body: []byte(`{"u":"a"}`)},
		Response: proxy.Message{Headers: respH, Body: []byte("<h1>ok</h1>")},
	}
	out, err := Marshal([]*proxy.Flow{f}, "1.0")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	log := parsed["log"].(map[string]any)
	if log["version"] != "1.2" {
		t.Fatalf("version = %v", log["version"])
	}
	entries := log["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("entries = %d", len(entries))
	}
	e := entries[0].(map[string]any)
	req := e["request"].(map[string]any)
	if req["method"] != "POST" || req["url"] != "https://api.example.com:443/login" {
		t.Fatalf("request wrong: %v", req)
	}
	if req["postData"].(map[string]any)["text"] != `{"u":"a"}` {
		t.Fatalf("postData wrong: %v", req["postData"])
	}
	resp := e["response"].(map[string]any)
	if int(resp["status"].(float64)) != 200 || resp["statusText"] != "OK" {
		t.Fatalf("response status wrong: %v", resp)
	}
	if resp["redirectURL"] != "/next" {
		t.Fatalf("redirectURL = %v", resp["redirectURL"])
	}
}

func TestBinaryBodyBase64(t *testing.T) {
	binary := []byte{0xff, 0xfe, 0x00, 0x01}
	f := &proxy.Flow{
		Method: "GET", URL: "http://x/", StatusCode: 200,
		Response: proxy.Message{Headers: http.Header{}, Body: binary},
	}
	out, _ := Marshal([]*proxy.Flow{f}, "1.0")
	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)
	content := parsed["log"].(map[string]any)["entries"].([]any)[0].(map[string]any)["response"].(map[string]any)["content"].(map[string]any)
	if content["encoding"] != "base64" {
		t.Fatalf("expected base64 encoding, got %v", content["encoding"])
	}
	dec, err := base64.StdEncoding.DecodeString(content["text"].(string))
	if err != nil || string(dec) != string(binary) {
		t.Fatalf("base64 roundtrip failed: %v", err)
	}
}

func TestUnmarshalRoundTrip(t *testing.T) {
	reqH := http.Header{"User-Agent": {"kanca"}, "Content-Type": {"application/json"}}
	respH := http.Header{"Content-Type": {"text/html"}, "Set-Cookie": {"a=1"}}
	orig := &proxy.Flow{
		ID: 1, Scheme: "https", Method: "POST", Host: "api.example.com",
		Path: "/login?x=1", URL: "https://api.example.com/login?x=1", StatusCode: 200,
		Duration: 33, Started: time.Unix(1700000000, 0).UTC(),
		Request:  proxy.Message{Headers: reqH, Body: []byte(`{"u":"a"}`)},
		Response: proxy.Message{Headers: respH, Body: []byte("<h1>ok</h1>")},
	}

	data, err := Marshal([]*proxy.Flow{orig}, "1.0")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	flows, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("flows = %d", len(flows))
	}
	got := flows[0]
	if got.Method != "POST" || got.Scheme != "https" || got.Host != "api.example.com" {
		t.Fatalf("meta lost: %+v", got)
	}
	if got.StatusCode != 200 || got.URL != orig.URL {
		t.Fatalf("meta2 lost: %+v", got)
	}
	if string(got.Request.Body) != `{"u":"a"}` {
		t.Fatalf("request body lost: %q", got.Request.Body)
	}
	if string(got.Response.Body) != "<h1>ok</h1>" {
		t.Fatalf("response body lost: %q", got.Response.Body)
	}
	if got.Request.Headers.Get("User-Agent") != "kanca" {
		t.Fatalf("request headers lost: %v", got.Request.Headers)
	}
	if got.Response.Headers.Get("Set-Cookie") != "a=1" {
		t.Fatalf("response headers lost: %v", got.Response.Headers)
	}
	// Reconstructed raw request must be a well-formed HTTP/1.1 message.
	raw := string(got.Request.Raw)
	if !strings.HasPrefix(raw, "POST /login?x=1 HTTP/1.1\r\n") {
		t.Fatalf("request raw malformed: %q", raw)
	}
	if !strings.Contains(raw, "Host: api.example.com\r\n") {
		t.Fatalf("request raw missing Host: %q", raw)
	}
}

func TestUnmarshalBinaryBody(t *testing.T) {
	binary := []byte{0x00, 0xff, 0x10}
	orig := &proxy.Flow{
		Method: "GET", URL: "http://x/img", StatusCode: 200,
		Request:  proxy.Message{Headers: http.Header{}},
		Response: proxy.Message{Headers: http.Header{"Content-Type": {"image/png"}}, Body: binary},
	}
	data, _ := Marshal([]*proxy.Flow{orig}, "1.0")
	flows, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !bytes.Equal(flows[0].Response.Body, binary) {
		t.Fatalf("binary body not restored: %x", flows[0].Response.Body)
	}
}

func TestUnmarshalSkipsPseudoHeaders(t *testing.T) {
	// A HAR exported from a browser dev-tools capture of an HTTP/2 request
	// carries pseudo-headers like ":method"; they must be dropped from the
	// reconstructed HTTP/1.1 message rather than emitted as invalid lines.
	harDoc := `{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{
		"startedDateTime":"2023-11-14T00:00:00Z","time":1,
		"request":{"method":"GET","url":"https://h2.example.com/","httpVersion":"HTTP/2",
			"headers":[{"name":":method","value":"GET"},{"name":":authority","value":"h2.example.com"},{"name":"accept","value":"*/*"}],
			"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},
		"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/2",
			"headers":[{"name":"content-type","value":"text/plain"}],"cookies":[],
			"content":{"size":2,"mimeType":"text/plain","text":"hi"},"redirectURL":"","headersSize":-1,"bodySize":2},
		"cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}`
	flows, err := Unmarshal([]byte(harDoc))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	raw := string(flows[0].Request.Raw)
	if strings.Contains(raw, ":method") || strings.Contains(raw, ":authority") {
		t.Fatalf("pseudo-headers leaked into raw request: %q", raw)
	}
	if !strings.Contains(raw, "Accept: */*") { // canonicalised by net/http
		t.Fatalf("normal header lost: %q", raw)
	}
}

func TestMarshalFillsQueryCookiesSizes(t *testing.T) {
	reqH := http.Header{"Cookie": {"a=1; b=two"}, "Content-Type": {"application/x-www-form-urlencoded"}}
	respH := http.Header{"Content-Type": {"text/html"}, "Set-Cookie": {"sid=abc; Path=/; HttpOnly", "x=1; Secure"}}
	f := &proxy.Flow{
		ID: 1, Scheme: "https", Method: "POST", Host: "ex.test:443",
		Path: "/s?q=hi&page=2", URL: "https://ex.test:443/s?q=hi&page=2",
		StatusCode: 200, Duration: 42, Started: time.Unix(1700000000, 0).UTC(),
		Request:  proxy.Message{Raw: []byte("POST /s HTTP/1.1\r\n\r\nemail=a%40b.com&x=1"), Headers: reqH, Body: []byte("email=a%40b.com&x=1")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nhello"), Headers: respH, Body: []byte("hello")},
	}
	out, err := Marshal([]*proxy.Flow{f}, "t")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed struct {
		Log struct {
			Entries []struct {
				Time    int64 `json:"time"`
				Timings struct {
					Wait int64 `json:"wait"`
				} `json:"timings"`
				Request struct {
					QueryString []struct {
						Name, Value string
					} `json:"queryString"`
					Cookies []struct {
						Name, Value string
					} `json:"cookies"`
					HeadersSize int `json:"headersSize"`
					PostData    struct {
						Params []struct {
							Name, Value string
						} `json:"params"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Cookies []struct {
						Name, Value string
					} `json:"cookies"`
					HeadersSize int `json:"headersSize"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("reparse: %v", err)
	}
	e := parsed.Log.Entries[0]
	if e.Time != 42 || e.Timings.Wait != 42 {
		t.Fatalf("timings lost: %+v", e)
	}
	if len(e.Request.QueryString) != 2 || e.Request.QueryString[0].Name != "page" {
		t.Fatalf("queryString wrong: %+v", e.Request.QueryString)
	}
	if len(e.Request.Cookies) != 2 || e.Request.Cookies[0].Value != "1" {
		t.Fatalf("request cookies wrong: %+v", e.Request.Cookies)
	}
	if len(e.Request.PostData.Params) != 2 || e.Request.PostData.Params[0].Value != "a@b.com" {
		t.Fatalf("post params wrong: %+v", e.Request.PostData.Params)
	}
	if len(e.Response.Cookies) != 2 || e.Response.Cookies[0].Name != "sid" {
		t.Fatalf("response cookies wrong: %+v", e.Response.Cookies)
	}
	if e.Request.HeadersSize != len("POST /s HTTP/1.1\r\n\r\n") || e.Response.HeadersSize != len("HTTP/1.1 200 OK\r\n\r\n") {
		t.Fatalf("header sizes wrong: %d / %d", e.Request.HeadersSize, e.Response.HeadersSize)
	}
}

// What Chrome's "Save all as HAR" writes: durations with fractions, sizes of
// -1, fields of its own.
const chromeHAR = `{"log":{"version":"1.2","creator":{"name":"WebInspector","version":"537.36"},"pages":[],"entries":[{
"_initiator":{"type":"other"},"_priority":"VeryHigh","_resourceType":"document","cache":{},"connection":"443",
"pageref":"page_1","request":{"method":"POST","url":"https://shop.example/login?next=%2F","httpVersion":"http/2.0",
"headers":[{"name":":authority","value":"shop.example"},{"name":"content-type","value":"application/x-www-form-urlencoded"}],
"queryString":[{"name":"next","value":"%2F"}],"cookies":[],"headersSize":-1,"bodySize":11,
"postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"user","value":"a b"},{"name":"p","value":"x&y"}]}},
"response":{"status":200,"statusText":"","httpVersion":"http/2.0","headers":[{"name":"content-type","value":"text/html"}],
"cookies":[],"content":{"size":5,"mimeType":"text/html","text":"hello"},"redirectURL":"","headersSize":-1,"bodySize":-1,"_transferSize":312},
"serverIPAddress":"192.0.2.1","startedDateTime":"2026-12-01T10:20:30.123Z","time":123.70800000033341,
"timings":{"blocked":2.1,"dns":-1,"ssl":-1,"connect":-1,"send":0.123,"wait":120.5,"receive":0.9,"_blocked_queueing":1.9}}]}}`

func TestUnmarshalChromeExport(t *testing.T) {
	flows, err := Unmarshal([]byte(chromeHAR))
	if err != nil {
		t.Fatal(err)
	}
	f := flows[0]
	if f.Duration != 124 || f.StatusCode != 200 || f.Response.BodyString() != "hello" {
		t.Errorf("flow = %+v", f)
	}
	if got := f.Request.BodyString(); got != "user=a+b&p=x%26y" {
		t.Errorf("request body = %q", got)
	}
}

func TestCommentsSurviveExport(t *testing.T) {
	out, err := Marshal([]*proxy.Flow{{ID: 1, Method: "GET", Scheme: "https", Host: "a", Path: "/", URL: "https://a/", Comment: "check this"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	flows, err := Unmarshal(out)
	if err != nil || flows[0].Comment != "check this" {
		t.Fatalf("comment lost: %+v, %v", flows, err)
	}
}
