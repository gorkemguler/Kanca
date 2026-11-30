package spider

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

// The spider reads links out of HTML without a full parser: it scans tags,
// tolerating attribute values that hold '>' inside quotes, and skips what
// browsers don't treat as markup (comments, script and style bodies).

var (
	commentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	rawTextRe = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)\s*>`)
	tagRe     = regexp.MustCompile(`(?is)<(/?)([a-z][a-z0-9]*)\b((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	attrRe    = regexp.MustCompile("(?s)([^\\s\"'=<>/`]+)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+)))?")
)

// placeholder fills form fields that have no value of their own, so the
// parameter is still sent and becomes something to scan.
const placeholder = "kanca"

func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(s, -1) {
		name := strings.ToLower(m[1])
		if _, dup := out[name]; dup {
			continue // the first occurrence wins, as in browsers
		}
		out[name] = html.UnescapeString(m[2] + m[3] + m[4])
	}
	return out
}

// form collects one <form>'s fields until its closing tag.
type form struct {
	action string
	get    bool
	fields url.Values
}

// extract returns the absolute URLs an HTML page leads to with GET: links,
// image maps, frames, and GET forms submitted with their default values. POST
// forms are left alone, since submitting them can change state. base is the
// page's own URL; a <base href> overrides it.
func extract(base *url.URL, body string) []string {
	body = commentRe.ReplaceAllString(body, "")
	body = rawTextRe.ReplaceAllString(body, "")

	var out []string
	add := func(ref string) {
		if u := resolve(base, ref); u != "" {
			out = append(out, u)
		}
	}
	var cur *form
	finish := func() {
		if cur == nil {
			return
		}
		if cur.get {
			if u, err := url.Parse(resolve(base, cur.action)); err == nil && u.Scheme != "" {
				u.RawQuery = cur.fields.Encode() // sorted by name, so stable between runs
				out = append(out, u.String())
			}
		}
		cur = nil
	}

	for _, m := range tagRe.FindAllStringSubmatch(body, -1) {
		closing, name, a := m[1] == "/", strings.ToLower(m[2]), attrs(m[3])
		if closing {
			if name == "form" {
				finish()
			}
			continue
		}
		switch name {
		case "base":
			if href, ok := a["href"]; ok {
				if u, err := base.Parse(strings.TrimSpace(href)); err == nil {
					base = u
				}
			}
		case "a", "area":
			add(a["href"])
		case "iframe", "frame":
			add(a["src"])
		case "form":
			finish() // an unclosed form ends where the next one starts
			action, ok := a["action"]
			if !ok || strings.TrimSpace(action) == "" {
				action = base.String()
			}
			cur = &form{action: action, get: !strings.EqualFold(strings.TrimSpace(a["method"]), "post"), fields: url.Values{}}
		case "input":
			if cur == nil || a["name"] == "" {
				continue
			}
			switch strings.ToLower(a["type"]) {
			case "submit", "button", "reset", "image", "file":
				continue
			case "checkbox", "radio":
				if _, checked := a["checked"]; !checked {
					continue
				}
			}
			v := a["value"]
			if v == "" {
				v = placeholder
			}
			if cur.fields.Get(a["name"]) == "" {
				cur.fields.Set(a["name"], v)
			}
		case "textarea", "select":
			if cur != nil && a["name"] != "" && cur.fields.Get(a["name"]) == "" {
				cur.fields.Set(a["name"], placeholder)
			}
		}
	}
	finish()
	return out
}

// resolve makes ref absolute against base and drops the fragment. Schemes the
// spider can't fetch (javascript:, mailto:, data:, ...) and bare fragments
// resolve to "".
func resolve(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

var locRe = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

// sitemapURLs returns the <loc> entries of a sitemap.xml body.
func sitemapURLs(body string) []string {
	var out []string
	for _, m := range locRe.FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}
