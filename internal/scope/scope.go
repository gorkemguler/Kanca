// Package scope matches hosts against a target-scope list.
package scope

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Parse turns what people enter for a host (a name, host:port or URL) into a
// pattern for Matches: a lower-case name or address, or "*." and a name.
func Parse(entry string) (string, error) {
	h := strings.TrimSpace(entry)
	if _, err := netip.ParsePrefix(h); err == nil {
		return "", fmt.Errorf("%s is a range of addresses: add the ones you need one by one", h)
	}
	if _, rest, ok := strings.Cut(h, "://"); ok {
		h = rest
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		if j := strings.IndexByte(h, ']'); j > 0 {
			h = h[1:j]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	h, wildcard := strings.CutPrefix(h, "*.")
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if ip, err := netip.ParseAddr(h); err == nil && !wildcard {
		return ip.String(), nil
	}
	h, ok := name(h)
	if !ok {
		return "", fmt.Errorf("%q isn't a host: enter a domain such as example.com, an IP address or a URL", strings.TrimSpace(entry))
	}
	if !wildcard {
		return h, nil
	}
	if !strings.Contains(h, ".") && !private[h] {
		return "", fmt.Errorf("*.%s would cover every .%s site", h, h)
	}
	return "*." + h, nil
}

// private are top-level domains that no public site has.
var private = map[string]bool{
	"corp": true, "example": true, "home": true, "internal": true, "invalid": true,
	"lan": true, "local": true, "localhost": true, "test": true,
}

// name returns a host name the way it is sent, with letters outside of ASCII
// in Punycode, and whether it is one.
func name(h string) (string, bool) {
	if strings.IndexFunc(h, func(r rune) bool { return r > 127 }) >= 0 {
		// Go's HTTP client has the conversion, but only does it for a request.
		var b bytes.Buffer
		if (&http.Request{URL: &url.URL{Scheme: "http", Host: h}}).Write(&b) != nil {
			return "", false
		}
		r, err := http.ReadRequest(bufio.NewReader(&b))
		if err != nil {
			return "", false
		}
		h = r.Host
	}
	if len(h) > 253 {
		return "", false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", false
		}
	}
	// What ends in a number is an address, and this isn't a complete one.
	return h, strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// ParseAll parses a list of entries and leaves out empty and repeated ones.
func ParseAll(entries []string) ([]string, error) { return parse(entries, false) }

// Normalize is ParseAll for lists that were stored earlier: it also leaves out
// what isn't a host.
func Normalize(entries []string) []string {
	out, _ := parse(entries, true)
	return out
}

func parse(entries []string, skip bool) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.TrimSpace(e) == "" {
			continue
		}
		h, err := Parse(e)
		if err != nil {
			if skip {
				continue
			}
			return nil, err
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// Matches reports whether host matches pat: exactly, as a parent domain
// ("example.com" covers "api.example.com"), or via "*.example.com" for
// subdomains only. A name without a dot covers only itself, or "com" would be
// half the web. Both are expected lower-case.
func Matches(host, pat string) bool {
	if pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		return strings.HasSuffix(host, pat[1:])
	}
	return host == pat || strings.Contains(pat, ".") && strings.HasSuffix(host, "."+pat)
}

// Matcher returns a predicate over hosts for the given entries, or nil when
// there are none.
func Matcher(hosts []string) func(host string) bool {
	hosts = Normalize(hosts)
	if len(hosts) == 0 {
		return nil
	}
	return func(host string) bool {
		host = strings.ToLower(host)
		for _, pat := range hosts {
			if Matches(host, pat) {
				return true
			}
		}
		return false
	}
}
