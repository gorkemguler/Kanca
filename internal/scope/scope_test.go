package scope

import (
	"slices"
	"strings"
	"testing"
)

func TestMatches(t *testing.T) {
	cases := []struct {
		host, pat string
		want      bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},       // parent domain covers subdomain
		{"example.com.evil.com", "example.com", false}, // not a real subdomain
		{"evilexample.com", "example.com", false},
		{"api.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false}, // wildcard is subdomains only
		{"10.0.0.5", "10.0.0.5", true},
		{"other.com", "example.com", false},
		{"localhost", "localhost", true},
		{"example.com", "com", false}, // a name without a dot is only itself
		{"app.localhost", "*.localhost", true},
	}
	for _, c := range cases {
		if got := Matches(c.host, c.pat); got != c.want {
			t.Errorf("Matches(%q,%q)=%v want %v", c.host, c.pat, got, c.want)
		}
	}
}

func TestMatcher(t *testing.T) {
	if Matcher([]string{" ", ""}) != nil {
		t.Fatal("no entries should give a nil matcher")
	}
	m := Matcher([]string{" Example.COM "})
	if !m("API.example.com") || m("other.org") {
		t.Fatal("matcher should normalise entries and hosts")
	}
}

func TestNormalizeAcceptsPastedURLs(t *testing.T) {
	got := Normalize([]string{"https://GorkemGuler.art/projects?x=1", "gorkemguler.art:443", " *.Example.com ", "[::1]:8080", "user@host.test", "", "10.0.0.5"})
	want := []string{"gorkemguler.art", "*.example.com", "::1", "host.test", "10.0.0.5"}
	if !slices.Equal(got, want) {
		t.Fatalf("Normalize = %q, want %q", got, want)
	}
}

func TestParse(t *testing.T) {
	for entry, want := range map[string]string{
		"Example.com.":            "example.com",
		"localhost:3000":          "localhost",
		"*.localhost":             "*.localhost",
		"my_app.example.com":      "my_app.example.com",
		"http://10.0.0.5/24":      "10.0.0.5",
		"[2001:DB8::0:1]:443":     "2001:db8::1",
		"2001:db8::1":             "2001:db8::1",
		"müşteri.com.tr":          "xn--mteri-kva70e.com.tr",
		"https://*.ÖRNEK.com/a?b": "*.xn--rnek-4qa.com",
	} {
		if got, err := Parse(entry); err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v, want %q", entry, got, err, want)
		}
	}
	for entry, reason := range map[string]string{
		"not a host!!": "isn't a host", "example..com": "isn't a host", "*": "isn't a host",
		"a.*.example.com": "isn't a host", "192.168.1": "isn't a host", "300.1.1.1": "isn't a host",
		"https://": "isn't a host", "*.10.0.0.5": "isn't a host",
		"*.com": "every .com site", "10.0.0.0/24": "range of addresses",
	} {
		if got, err := Parse(entry); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("Parse(%q) = %q, %v, want an error with %q", entry, got, err, reason)
		}
	}
	if got, err := ParseAll([]string{"a.test", " ", "A.test:80"}); err != nil || !slices.Equal(got, []string{"a.test"}) {
		t.Errorf("ParseAll = %q, %v", got, err)
	}
	if _, err := ParseAll([]string{"a.test", "b c"}); err == nil {
		t.Error("ParseAll accepted a bad entry")
	}
	if got := Normalize([]string{"a.test", "b c"}); !slices.Equal(got, []string{"a.test"}) {
		t.Errorf("Normalize = %q", got)
	}
}
