package scanner

import (
	"regexp"
	"strings"

	"github.com/gorkemguler/kanca/internal/proxy"
)

// DOM-based XSS can't be found from headers alone, and a full taint analysis is
// out of scope for a passive check. Instead this looks, in the JavaScript a
// page already served, for a dangerous sink (one that writes HTML, runs code or
// navigates) whose own value holds something an attacker controls (the URL,
// referrer, window name, cookie or web storage), either directly or through a
// variable set shortly before. It is a lead to review by hand, not a confirmed
// finding, so it reports as Low.

// domSink is a place where a string turns into markup, code or a page.
type domSink struct {
	label string
	// words are what to look for. The first match of re must begin at one of
	// them; it ends where the sink's value begins.
	words []string
	re    *regexp.Regexp
	// navigates marks a sink that loads the value as a URL, which is only
	// dangerous if the attacker controls where it begins.
	navigates bool
}

var domSinks = []domSink{
	{label: "innerHTML", words: []string{"innerHTML"}, re: regexp.MustCompile(`^innerHTML\s*\+?=`)},
	{label: "outerHTML", words: []string{"outerHTML"}, re: regexp.MustCompile(`^outerHTML\s*\+?=`)},
	{label: "insertAdjacentHTML", words: []string{"insertAdjacentHTML"}, re: regexp.MustCompile(`^insertAdjacentHTML\s*\(`)},
	{label: "document.write", words: []string{"document.write"}, re: regexp.MustCompile(`^document\.write(ln)?\s*\(`)},
	{label: "eval", words: []string{"eval"}, re: regexp.MustCompile(`^eval\s*\(`)},
	{label: "new Function", words: []string{"new Function"}, re: regexp.MustCompile(`^new\s+Function\s*\(`)},
	{label: "jQuery HTML sink", words: []string{"$", "jQuery"},
		// Only jQuery's methods take markup. The DOM's append() inserts text, and
		// URLSearchParams and FormData have an append() of their own.
		re: regexp.MustCompile(`^(?:(?:\$|jQuery)\s*\([^()]*\)|\$[\w$]+)(?:\s*\.\s*\w+\s*\([^()]*\))*?\s*\.\s*(?:html|after|before|append|prepend|replaceWith)\s*\(`)},
	{label: "location assignment", words: []string{"location"}, navigates: true,
		re: regexp.MustCompile(`^location\s*(?:(?:\.\s*href\s*)?=|\.\s*(?:assign|replace)\s*\()`)},
}

// domSource matches input an attacker can influence through the browser. A
// location that belongs to another object (user.location) is something else,
// unless it has the parts of a URL.
var domSource = regexp.MustCompile(`\blocation\s*\.\s*(?:hash|search|href|pathname)\b|(?:^|[^.\w$])(?:(?:window|document|self|top|parent|globalThis)\s*\.\s*)?location\s*(?:[)+,;\]?&|]|$)|\bdocument\s*\.\s*(?:URL|documentURI|baseURI|referrer|cookie)\b|\bwindow\s*\.\s*name\b|\b(?:localStorage|sessionStorage)\b`)

// navSource matches the input that can hold any URL, a javascript: one
// included. The referrer and the page's own address can't.
var navSource = regexp.MustCompile(`\blocation\s*\.\s*(?:hash|search)\b|\bwindow\s*\.\s*name\b`)

// ownAddress matches a value that begins with the page's own address or with
// fixed text, so that navigating to it can't leave the site or run code.
var ownAddress = regexp.MustCompile("^[\\s(]*(?:[\"'`]|(?:(?:window|document|self|top|parent)\\s*\\.\\s*)*location\\s*(?:$|[^.\\w]|\\.\\s*(?:href|origin|protocol|host|hostname|pathname)\\b))")

// domAssignment matches the start of a variable's assignment.
var domAssignment = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=`)

const (
	domReach   = 600 // how far before a sink a variable's assignment is looked for
	domValue   = 600 // how much of a value is read
	domMaxBody = 4 << 20
)

// domXSS scans an HTML or JavaScript response for sinks that are fed from a
// source. It reports at most one finding per kind of sink so a big bundle can't
// flood the list.
func domXSS(f *proxy.Flow) []candidate {
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	if !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "ecmascript") {
		return nil
	}
	body := f.Response.DecodedBodyString()
	if len(body) > domMaxBody {
		return nil // too large to scan cheaply
	}
	var out []candidate
	for _, sink := range domSinks {
		if src := sink.source(body); src != "" {
			out = append(out, candidate{sev: Low, page: true, title: "Potential DOM-based XSS (" + sink.label + ")",
				detail: "A client-side script feeds a browser-controlled source (" + src + ") into the " + sink.label +
					" sink. If the value isn't sanitised this is DOM-based XSS; review the script by hand."})
		}
	}
	return out
}

// source returns the attacker-controlled input that reaches the first use of
// the sink that gets any, or "".
func (k domSink) source(body string) string {
	for _, word := range k.words {
		for at := 0; ; at += len(word) {
			i := strings.Index(body[at:], word)
			if i < 0 {
				break
			}
			at += i
			if at > 0 && identifier(body[at-1]) {
				continue // the end of a longer name
			}
			m := k.re.FindStringIndex(body[at:min(len(body), at+domValue)])
			if m == nil {
				continue
			}
			start := at + m[1]
			call := body[start-1] == '('
			if !call && start < len(body) && body[start] == '=' {
				continue // a comparison
			}
			value := expression(body[start:min(len(body), start+domValue)], call)
			if src := k.sourceIn(value); src != "" {
				return src
			}
			if src := k.assignedSource(body[max(0, at-domReach):at], value); src != "" {
				return src
			}
		}
	}
	return ""
}

func identifier(c byte) bool {
	return c == '_' || c == '$' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// sourceIn returns the first source in a value that is dangerous in the sink.
func (k domSink) sourceIn(value string) string {
	re := domSource
	if k.navigates {
		if ownAddress.MatchString(value) {
			return ""
		}
		re = navSource
	}
	return strings.Trim(re.FindString(value), " \t\r\n()[]{},;+?:&|!=<>*/-")
}

// assignedSource follows the variables that are set in before, the code that
// leads up to a sink, and returns the source that reaches the sink's value
// through them.
func (k domSink) assignedSource(before, value string) string {
	from := map[string]string{} // the source each variable holds
	reaches := func(expr string) string {
		if k.navigates && ownAddress.MatchString(expr) {
			return ""
		}
		for name, src := range from {
			if usesName(expr, name) {
				return src
			}
		}
		return ""
	}
	for _, m := range domAssignment.FindAllStringSubmatchIndex(before, -1) {
		name, end := before[m[2]:m[3]], m[1]
		if end < len(before) && (before[end] == '=' || before[end] == '>') {
			continue // a comparison or an arrow function
		}
		assigned := expression(before[end:], false)
		src := k.sourceIn(assigned)
		if src == "" {
			src = reaches(assigned)
		}
		if src != "" {
			from[name] = src
		} else {
			delete(from, name)
		}
	}
	return reaches(value)
}

// usesName reports whether an expression uses the variable name.
func usesName(expr, name string) bool {
	for at := 0; ; at += len(name) {
		i := strings.Index(expr[at:], name)
		if i < 0 {
			return false
		}
		at += i
		end := at + len(name)
		if (at == 0 || !identifier(expr[at-1]) && expr[at-1] != '.') && (end == len(expr) || !identifier(expr[end])) {
			return true
		}
	}
}

// expression returns the JavaScript expression that s begins with, up to the
// end of the statement or, if args is set, of the argument list. The text of
// quoted strings is blanked out, since it isn't code; template literals stay,
// as they can hold some.
func expression(s string, args bool) string {
	out := []byte(s)
	depth := 0
	last := byte('=') // the last character that isn't a space
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', '\r':
			continue
		case '\n':
			// A line break ends the statement unless the expression goes on.
			next := strings.TrimLeft(s[i:], " \t\r\n")
			if depth == 0 && next != "" && !strings.ContainsRune("=+-*/%,?:&|.(<>!", rune(last)) && !strings.ContainsRune("+-*/%?:&|.,)<>=", rune(next[0])) {
				return string(out[:i])
			}
			continue
		case '"', '\'', '`':
			end := i + 1
			for end < len(s) && s[end] != c {
				if s[end] == '\\' {
					end++
				}
				end++
			}
			if c != '`' {
				for j := i + 1; j < min(end, len(s)); j++ {
					out[j] = ' '
				}
			}
			i = end
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return string(out[:i])
			}
		case ';', ',':
			if depth == 0 && (c == ';' || !args) {
				return string(out[:i])
			}
		}
		last = c
	}
	return string(out)
}
