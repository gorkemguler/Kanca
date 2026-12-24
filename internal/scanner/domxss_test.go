package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gorkemguler/kanca/internal/proxy"
)

func htmlFlow(body string) *proxy.Flow {
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	return &proxy.Flow{
		ID: 1, Scheme: "https", Host: "example.com", URL: "https://example.com/",
		StatusCode: 200,
		Response:   proxy.Message{Headers: h, Body: []byte(body)},
	}
}

func TestDOMXSSDetectsSourceToSink(t *testing.T) {
	s := New()
	s.Inspect(htmlFlow(`<script>
	var q = location.hash.slice(1);
	document.getElementById("out").innerHTML = q;
	</script>`))
	got := titles(s.Findings())
	if !got["Potential DOM-based XSS (innerHTML)"] {
		t.Fatalf("expected a DOM-XSS innerHTML finding, got %v", got)
	}
}

func TestDOMXSSDetectsDocumentWrite(t *testing.T) {
	s := New()
	s.Inspect(htmlFlow(`<script>document.write(decodeURIComponent(location.search));</script>`))
	if !titles(s.Findings())["Potential DOM-based XSS (document.write)"] {
		t.Fatalf("expected a document.write finding, got %v", titles(s.Findings()))
	}
}

func TestDOMXSSIgnoresSinkWithoutSource(t *testing.T) {
	s := New()
	// innerHTML fed from a server-rendered constant, no browser source nearby.
	s.Inspect(htmlFlow(`<script>el.innerHTML = "<b>Welcome back</b>";</script>`))
	for title := range titles(s.Findings()) {
		if len(title) >= 8 && title[:8] == "Potential" {
			t.Fatalf("a sink with no source should not be reported: %v", title)
		}
	}
}

func hasDOMFinding(fs []Finding) bool {
	for _, f := range fs {
		if len(f.Title) >= 9 && f.Title[:9] == "Potential" {
			return true
		}
	}
	return false
}

func TestDOMXSSIgnoresSourceWithoutSink(t *testing.T) {
	s := New()
	s.Inspect(htmlFlow(`<script>var page = location.pathname; analytics.track(page);</script>`))
	if hasDOMFinding(s.Findings()) {
		t.Fatalf("a source with no sink should not be reported: %v", titles(s.Findings()))
	}
}

func TestDOMXSSSkipsNonScriptContent(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	s.Inspect(&proxy.Flow{
		ID: 1, Scheme: "https", Host: "example.com", URL: "https://example.com/api",
		StatusCode: 200,
		Response:   proxy.Message{Headers: h, Body: []byte(`{"innerHTML":"location.hash"}`)},
	})
	if hasDOMFinding(s.Findings()) {
		t.Fatalf("JSON must not be scanned for DOM XSS: %v", titles(s.Findings()))
	}
}

func TestDOMXSSOnePerSinkKind(t *testing.T) {
	s := New()
	s.Inspect(htmlFlow(`<script>
	a.innerHTML = location.hash;
	b.innerHTML = location.search;
	c.innerHTML = document.referrer;
	</script>`))
	n := 0
	for title := range titles(s.Findings()) {
		if title == "Potential DOM-based XSS (innerHTML)" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected one innerHTML finding across repeats, got %d", n)
	}
}

func domSinksIn(js string) []string {
	var out []string
	for _, c := range domXSS(htmlFlow("<script>" + js + "</script>")) {
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(c.title, "Potential DOM-based XSS ("), ")"))
	}
	return out
}

func TestDOMXSSFindsWhatReachesASink(t *testing.T) {
	for js, want := range map[string]string{
		`el.innerHTML = decodeURIComponent(location.hash.slice(1));`:                   "innerHTML",
		`el.innerHTML += "<p>" + document.referrer + "</p>"`:                           "innerHTML",
		"el.innerHTML = `<b>${window.location.hash}</b>`;":                             "innerHTML",
		"el.innerHTML = '<b>' +\n   location.search +\n   '</b>'":                      "innerHTML",
		`node.outerHTML=window.name`:                                                   "outerHTML",
		`x.insertAdjacentHTML('beforeend', document.URL)`:                              "insertAdjacentHTML",
		`document.write("<img src='" + location.search + "'>")`:                        "document.write",
		`eval(localStorage.getItem("code"))`:                                           "eval",
		`new Function(location.hash.substr(1))()`:                                      "new Function",
		`$('#out').html(location.hash)`:                                                "jQuery HTML sink",
		`jQuery("#out").show().append(unescape(window.location))`:                      "jQuery HTML sink",
		`$el.prepend(document.cookie)`:                                                 "jQuery HTML sink",
		`location.href = new URLSearchParams(location.search).get("next")`:             "location assignment",
		`location.replace(decodeURIComponent(location.hash.slice(1)))`:                 "location assignment",
		`var n=new URLSearchParams(window.location.search).get('n');if(n){location=n}`: "location assignment",
		`const p = new URLSearchParams(location.search); const name = p.get("name");
		 greeting.innerHTML = "Hi " + name;`: "innerHTML",
	} {
		if got := domSinksIn(js); len(got) != 1 || got[0] != want {
			t.Errorf("%s\n\tfound %q, want %q", js, got, want)
		}
	}
}

func TestDOMXSSLeavesOrdinaryCodeAlone(t *testing.T) {
	for _, js := range []string{
		`window.location.href = "/login";`,
		`location = "/done"`,
		`setTimeout(() => { window.location.href = window.location.origin + "/x" + location.search }, 100)`,
		`location.href = location.pathname + "?page=2";`,
		`window.location = document.referrer;`,
		`if (location.href == "/a") { el.innerHTML = "" }`,
		`if (el.innerHTML == location.hash) go()`,
		`params.append("next", window.location.href); data.append('url', location.pathname);`,
		`list.append(item); window.location.reload();`,
		`a.innerHTML=b,location.hash="x";`,
		`el.innerHTML = "read location.hash in the docs"; track(location.hash);`,
		`card.innerHTML = "<p>" + user.location + "</p>"; row.innerHTML = tmpl({location: city});`,
		`var page = location.pathname; el.innerHTML = "<b>" + total + "</b>";`,
		`var u = location.search; u = "fixed"; el.innerHTML = u;`,
		`$('#menu').append('<li>One</li>'); $(window).on("hashchange", function () { show(location.hash) })`,
		`evaluate(location.hash); medieval(location.hash);`,
		`location.href.replace("a", location.hash)`,
	} {
		if got := domSinksIn(js); len(got) != 0 {
			t.Errorf("%s\n\treported as %q", js, got)
		}
	}
}
