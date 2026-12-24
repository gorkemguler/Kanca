package spider

import (
	"html"
	"iter"
	"net/url"
	"regexp"
	"strings"
)

// tag is a start or end tag of an HTML page.
type tag struct {
	name  string // lower-case
	end   bool
	attrs map[string]string // only of the tags in leads
}

// leads are the tags whose attributes extract looks at.
var leads = map[string]bool{
	"base": true, "a": true, "area": true, "iframe": true, "frame": true,
	"form": true, "input": true, "textarea": true, "select": true,
}

// holdsText are the elements in which a '<' doesn't begin a tag.
var holdsText = map[string]bool{"script": true, "style": true, "textarea": true, "title": true}

const space = " \t\r\n\f"

// tags yields the tags of a page as browsers read them: attribute values may
// contain '>', comments and scripts have no tags in them, and a tag that isn't
// finished doesn't count.
func tags(s string) iter.Seq[tag] {
	return func(yield func(tag) bool) {
		for {
			_, rest, ok := strings.Cut(s, "<")
			if !ok {
				return
			}
			s = rest
			if strings.HasPrefix(s, "!--") {
				_, s, _ = strings.Cut(s[1:], "-->") // <!--> is a comment, too
				continue
			}
			var t tag
			s, t.end = strings.CutPrefix(s, "/")
			n := strings.IndexAny(s, space+"/>")
			if n <= 0 || !letter(s[0]) {
				continue
			}
			t.name = strings.ToLower(s[:n])
			if s, ok = t.readAttrs(s[n:]); !ok || !yield(t) {
				return
			}
			if holdsText[t.name] && !t.end {
				s = s[endOfText(s, t.name):]
			}
		}
	}
}

func letter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

// readAttrs reads t's attributes from s, which begins after its name, and
// returns what follows the tag. ok is false if the page ends within it.
func (t *tag) readAttrs(s string) (rest string, ok bool) {
	for {
		s = strings.TrimLeft(s, space+"/")
		if s == "" {
			return "", false
		}
		if s[0] == '>' {
			return s[1:], true
		}
		n := strings.IndexAny(s[1:], space+"/>=") + 1
		if n == 0 {
			return "", false
		}
		name, value := s[:n], ""
		s = strings.TrimLeft(s[n:], space)
		if strings.HasPrefix(s, "=") {
			s = strings.TrimLeft(s[1:], space)
			quote, stop := 0, space+">"
			if s != "" && (s[0] == '"' || s[0] == '\'') {
				quote, stop = 1, s[:1]
			}
			end := strings.IndexAny(s[quote:], stop)
			if end < 0 {
				return "", false
			}
			value, s = s[quote:quote+end], s[end+2*quote:]
		}
		if !leads[t.name] || t.end {
			continue
		}
		if t.attrs == nil {
			t.attrs = map[string]string{}
		}
		name = strings.ToLower(name)
		if _, twice := t.attrs[name]; !twice {
			t.attrs[name] = html.UnescapeString(value)
		}
	}
}

// endOfText returns where the text of the element called name ends in s.
func endOfText(s, name string) int {
	for i := 0; ; {
		n := strings.Index(s[i:], "</")
		if n < 0 {
			return len(s)
		}
		i += n
		if after := s[i+2:]; len(after) >= len(name) && strings.EqualFold(after[:len(name)], name) {
			return i
		}
		i += 2
	}
}

// placeholder fills form fields that have no value of their own, so the
// parameter is still sent and becomes something to scan.
const placeholder = "kanca"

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

	for t := range tags(body) {
		if t.end {
			if t.name == "form" {
				finish()
			}
			continue
		}
		a := t.attrs
		switch t.name {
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
