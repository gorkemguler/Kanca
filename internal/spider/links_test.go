package spider

import (
	"net/url"
	"sort"
	"strings"
	"testing"
)

func extractFrom(t *testing.T, page, body string) []string {
	t.Helper()
	base, err := url.Parse(page)
	if err != nil {
		t.Fatal(err)
	}
	got := extract(base, body)
	sort.Strings(got)
	return got
}

func TestExtractLinksFramesAndGETForms(t *testing.T) {
	got := extractFrom(t, "https://shop.example/dir/page", `
<a href="/about">About</a>
<a href='rel?x=1&amp;y=2'>relative, entity-encoded</a>
<a title="a > b" href="/quoted-gt">a '>' inside quotes</a>
<area href="https://shop.example/map">
<iframe src="/frame"></iframe>
<a href="javascript:alert(1)">js</a>
<a href="mailto:x@example.com">mail</a>
<a href="#top">fragment</a>
<a href="/with-fragment#section">fragment dropped</a>
<!-- <a href="/in-comment"> -->
<script>var s = "<a href='/in-script'>";</script>
<form action="/search">
  <input name="q">
  <input type="hidden" name="cat" value="all">
  <input type="checkbox" name="new" checked>
  <input type="checkbox" name="used">
  <input type="submit" name="go" value="Go">
  <select name="sort"><option value="price">Price</option></select>
</form>
<form method="POST" action="/contact"><input name="email"></form>
`)
	want := []string{
		"https://shop.example/about",
		"https://shop.example/dir/rel?x=1&y=2",
		"https://shop.example/frame",
		"https://shop.example/map",
		"https://shop.example/quoted-gt",
		"https://shop.example/search?cat=all&new=kanca&q=kanca&sort=kanca",
		"https://shop.example/with-fragment",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("extract =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestExtractHonoursBaseAndFormDefaults(t *testing.T) {
	got := extractFrom(t, "https://shop.example/a/b", `
<base href="https://shop.example/root/">
<a href="child">child</a>
<form><input name="page" value="2"></form>
<form action="/two"><input name="k" value="v">
<form action="/three"><input name="z" value="1"></form>
`)
	want := []string{
		"https://shop.example/root/?page=2", // no action: the page itself, with <base>
		"https://shop.example/root/child",
		"https://shop.example/three?z=1",
		"https://shop.example/two?k=v", // an unclosed form ends at the next one
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("extract =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// What browsers make of markup that isn't tidy.
func TestExtractReadsTagsLikeABrowser(t *testing.T) {
	for page, want := range map[string]string{
		`<A HREF=/upper>`:                                             "/upper",
		`<a href = "/spaces" >`:                                       "/spaces",
		`<a href=/slash/>`:                                            "/slash/",
		`<a href="/first" href="/second">`:                            "/first",
		`<a class=x"y href="/quote-in-value">`:                        "/quote-in-value",
		`<a class="x"href="/no-space">`:                               "/no-space",
		`<a/href="/slash-instead-of-space">`:                          "/slash-instead-of-space",
		`<!--><a href="/after-empty-comment">`:                        "/after-empty-comment",
		`<!-- a > b --><a href="/after-comment">`:                     "/after-comment",
		`1 < 2 <a href="/after-less-than">`:                           "/after-less-than",
		`<script>"</div><a href='/x'>"</SCRIPT><a href="/script">`:    "/script",
		`<textarea><a href="/x"></textarea><a href="/textarea">`:      "/textarea",
		`<title><a href="/x"></title><a href="/title">`:               "/title",
		`<script src="/a.js"/><a href="/x"></script><a href="/self">`: "/self",
		`<abbr href="/x"><a href="/other-tag">`:                       "/other-tag",
		`<a href="/unfinished"`:                                       "",
		`<a href="/never-closed>text</a>`:                             "",
		`<a href="/x" title="`:                                        "",
		`<script><a href="/x">`:                                       "",
		`<!-- <a href="/x">`:                                          "",
		`<a href>`:                                                    "",
		`<`:                                                           "",
		`</`:                                                          "",
		`<a`:                                                          "",
		`<a href=`:                                                    "",
	} {
		if got := strings.Join(extractFrom(t, "https://shop.example/", page), " "); strings.ReplaceAll(got, "https://shop.example", "") != want {
			t.Errorf("%s: got %q, want %q", page, got, want)
		}
	}
}

func FuzzExtract(f *testing.F) {
	f.Add(`<a href="/x" b=c d='e'>1</a><!-- x --><script>y</script><form action=/f><input name=q></form>`)
	f.Add(`<a href="`)
	base, _ := url.Parse("https://shop.example/dir/page")
	f.Fuzz(func(t *testing.T, page string) {
		for _, u := range extract(base, page) {
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				t.Errorf("%q leads to %q", page, u)
			}
		}
	})
}

func TestSitemapURLs(t *testing.T) {
	got := sitemapURLs(`<?xml version="1.0"?><urlset><url><loc> https://shop.example/a </loc></url><url><loc>https://shop.example/b?x=1&amp;y=2</loc></url></urlset>`)
	if len(got) != 2 || got[0] != "https://shop.example/a" || got[1] != "https://shop.example/b?x=1&y=2" {
		t.Fatalf("sitemapURLs = %q", got)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"https://Shop.Example/x":     "https://shop.example:443/x",
		"https://shop.example:443/x": "https://shop.example:443/x",
		"https://shop.example:8443/": "https://shop.example:8443/",
		"http://shop.example:80/x":   "http://shop.example/x",
		"http://shop.example/x#frag": "http://shop.example/x",
		"http://[::1]:80/":           "http://[::1]/",
		"https://[::1]/":             "https://[::1]:443/",
	} {
		u, _ := url.Parse(in)
		normalize(u)
		if u.String() != want {
			t.Errorf("normalize(%s) = %s, want %s", in, u, want)
		}
	}
	for in, want := range map[string]string{
		"https://shop.example:443/":  "shop.example",
		"https://shop.example:8443/": "shop.example:8443",
		"http://shop.example/":       "shop.example",
		"https://[::1]:443/":         "[::1]",
	} {
		u, _ := url.Parse(in)
		if got := headerHost(u); got != want {
			t.Errorf("headerHost(%s) = %s, want %s", in, got, want)
		}
	}
}
