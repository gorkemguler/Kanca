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
