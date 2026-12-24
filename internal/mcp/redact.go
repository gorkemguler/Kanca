package mcp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// secretBox swaps secret values (cookies, tokens, passwords) for stable
// placeholders before traffic is shown to an AI assistant, and swaps them back
// when the assistant sends a request that contains them. The same value always
// gets the same placeholder, so the assistant can still correlate requests.
type secretBox struct {
	mu      sync.Mutex
	byValue map[string]string
	byKey   map[string]string
	// known replaces the secrets that are distinctive enough to be recognised
	// anywhere. It is rebuilt after a new one turned up.
	known *strings.Replacer
}

func newSecretBox() *secretBox {
	return &secretBox{byValue: map[string]string{}, byKey: map[string]string{}}
}

var placeholderRe = regexp.MustCompile(`\[\[KANCA_SECRET_[0-9]+\]\]`)

func (b *secretBox) mask(v string) string {
	if v == "" || placeholderRe.MatchString(v) {
		return v
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if k, ok := b.byValue[v]; ok {
		return k
	}
	k := fmt.Sprintf("[[KANCA_SECRET_%d]]", len(b.byKey)+1)
	b.byValue[v] = k
	b.byKey[k] = v
	b.known = nil
	return k
}

// unmask restores every known placeholder in s to its original value.
func (b *secretBox) unmask(s string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return placeholderRe.ReplaceAllStringFunc(s, func(k string) string {
		if v, ok := b.byKey[k]; ok {
			return v
		}
		return k
	})
}

// maskKnown masks JWTs, and secrets that were seen in one place wherever else
// they turn up, such as a session ID repeated in a page or an error message.
func (b *secretBox) maskKnown(s string) string {
	s = jwtRe.ReplaceAllStringFunc(s, b.mask)
	b.mu.Lock()
	if b.known == nil {
		var values, pairs []string
		for v := range b.byValue {
			if distinctive(v) {
				values = append(values, v)
			}
		}
		// Longer ones first, or a secret that begins like another one would be
		// replaced only up to there.
		slices.SortFunc(values, func(x, y string) int { return len(y) - len(x) })
		for _, v := range values {
			pairs = append(pairs, v, b.byValue[v])
		}
		b.known = strings.NewReplacer(pairs...)
	}
	known := b.known
	b.mu.Unlock()
	return known.Replace(s)
}

// distinctive reports whether a secret looks generated, so that the same text
// elsewhere can only be that secret. A cookie like lang=english doesn't.
func distinctive(v string) bool {
	if len(v) < 12 || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "http") {
		return false
	}
	letter, digit := false, false
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsLetter(r):
			letter = true
		case r <= ' ' || strings.ContainsRune(`<>"'`, r):
			return false
		}
	}
	return letter && digit
}

// secretWords mark a header, form field or JSON key that usually carries a
// credential, wherever they are in its name.
var secretWords = []string{"pass", "pwd", "token", "secret", "apikey", "api-key", "api_key", "accesskey", "access_key",
	"privatekey", "private_key", "session", "auth", "csrf", "xsrf", "otp", "cookie", "credential", "jwt", "signature"}

// harmlessWords contain one of secretWords and have nothing to do with it. The
// first three do, and stay as they are.
var harmlessWords = strings.NewReplacer("authoriz", "authoriz", "authoris", "authoris", "password", "password",
	"author", "", "passenger", "", "compass", "", "passage", "", "passive", "")

// sensitiveName reports whether a header, form field or JSON key name usually
// carries a credential.
func sensitiveName(name string) bool {
	n := harmlessWords.Replace(strings.ToLower(name))
	for _, w := range secretWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)

// maskMessage masks the head and the body of an HTTP request or response. The
// body may be cut off at the end.
func (b *secretBox) maskMessage(head, body string) (string, string) {
	lines := strings.Split(head, "\r\n")
	for i, line := range lines {
		if i == 0 {
			lines[0] = b.maskRequestLine(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		lines[i] = name + ": " + b.maskHeader(name, value)
	}
	if body != "" {
		body = b.maskBody(headerValue(head, "Content-Type"), body)
	}
	return strings.Join(lines, "\r\n"), body
}

func (b *secretBox) maskRequestLine(line string) string {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 || strings.HasPrefix(parts[0], "HTTP/") {
		return line // status line, or something we don't understand
	}
	return parts[0] + " " + b.maskURL(parts[1]) + " " + parts[2]
}

// maskURL masks a URL or request target: a password in front of the host, and
// the values of sensitive parameters.
func (b *secretBox) maskURL(target string) string {
	if m := userinfoRe.FindStringSubmatchIndex(target); m != nil {
		target = target[:m[2]] + b.mask(target[m[2]:m[3]]) + target[m[3]:]
	}
	return paramRe.ReplaceAllStringFunc(target, func(p string) string {
		k, v, _ := strings.Cut(p, "=")
		if sensitiveName(unescape(k[1:])) {
			return k + "=" + b.mask(v)
		}
		return p
	})
}

var (
	userinfoRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#@:]*:([^/?#@]+)@`)
	// paramRe matches a parameter in a URL's query or fragment.
	paramRe = regexp.MustCompile(`[?&;#][^=&;?#\s"'<>]{1,100}=[^&;#\s"'<>]+`)
)

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// maskQuery masks values of sensitive keys in a raw (still-encoded) query.
func (b *secretBox) maskQuery(q string) string {
	pairs := strings.Split(q, "&")
	for i, p := range pairs {
		if k, v, ok := strings.Cut(p, "="); ok && sensitiveName(unescape(k)) {
			pairs[i] = k + "=" + b.mask(v)
		}
	}
	return strings.Join(pairs, "&")
}

func (b *secretBox) maskHeader(name, value string) string {
	switch strings.ToLower(name) {
	case "cookie":
		parts := strings.Split(value, ";")
		for i, p := range parts {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok {
				parts[i] = k + "=" + b.mask(v)
			}
		}
		return strings.Join(parts, "; ")
	case "set-cookie":
		// Mask only the value; attributes (HttpOnly, Secure...) stay visible.
		first, rest, _ := strings.Cut(value, ";")
		if k, v, ok := strings.Cut(first, "="); ok {
			first = k + "=" + b.mask(v)
		}
		if rest != "" {
			return first + ";" + rest
		}
		return first
	case "authorization", "proxy-authorization":
		if scheme, cred, ok := strings.Cut(value, " "); ok {
			return scheme + " " + b.mask(cred)
		}
		return b.mask(value)
	case "www-authenticate", "proxy-authenticate", "authentication-info":
		return value // challenges, not credentials
	case "sec-websocket-key", "sec-websocket-accept":
		return value // a handshake check
	}
	if sensitiveName(name) {
		return b.mask(value)
	}
	return b.maskURL(value) // Referer, Location and the like
}

func (b *secretBox) maskBody(contentType, body string) string {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		return b.maskQuery(body)
	case strings.Contains(ct, "multipart/"):
		return replaceGroup(partRe, body, func(m []string) string {
			if sensitiveName(m[1]) {
				return b.mask(m[2])
			}
			return m[2]
		})
	case strings.Contains(ct, "json"):
		return b.maskPairs(body, func(string) bool { return true })
	}
	// A page, a script, XML or something undeclared: credentials are in data
	// that is embedded in it, in form fields, elements and links.
	body = b.maskPairs(body, distinctive)
	body = tagRe.ReplaceAllStringFunc(body, func(tag string) string {
		name, value := tagNameRe.FindStringSubmatch(tag), tagValueRe.FindStringSubmatchIndex(tag)
		if name == nil || value == nil {
			return tag
		}
		if v := tag[value[2]:value[3]]; sensitiveName(name[1]) || passwordRe.MatchString(tag) {
			return tag[:value[2]] + b.mask(html.UnescapeString(v)) + tag[value[3]:]
		}
		return tag
	})
	body = replaceGroup(elementRe, body, func(m []string) string {
		if sensitiveName(m[1]) && strings.TrimSpace(m[2]) != "" && (strings.Contains(ct, "xml") || distinctive(m[2])) {
			return b.mask(m[2])
		}
		return m[2]
	})
	return b.maskURL(body)
}

var (
	// pairRe matches "name": "value", in JSON or a script. The value may be cut
	// off at the end of the text.
	pairRe = regexp.MustCompile(`"((?:[^"\\]|\\.){1,100})"\s*:\s*"((?:[^"\\]|\\.)+)(?:"|\\?$)`)
	// codeRe matches a one-time code or password given as a number.
	codeRe = regexp.MustCompile(`(?i)"(?:pin|[^"\\]{0,60}(?:otp|pass|pwd)[^"\\]{0,60})"\s*:\s*([0-9]{4,})`)
	// assignRe matches name: 'value' and name = "value" in a script.
	assignRe = regexp.MustCompile(`([A-Za-z_$][\w$-]{1,100})["']?\s*[:=]\s*["']([^"'\\\s<>]{12,})["']`)
	// partRe matches the name and content of a part of a multipart body.
	partRe = regexp.MustCompile(`(?is)content-disposition:[^\r\n]*?\bname="([^"\r\n]*)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)(?:\r?\n--|$)`)
	// elementRe matches an XML element that holds text only.
	elementRe = regexp.MustCompile(`<([A-Za-z][\w:.-]*)(?:\s[^<>]*)?>([^<>]+)</`)

	tagRe      = regexp.MustCompile(`(?i)<(?:input|meta)\b[^<>]*>`)
	tagNameRe  = regexp.MustCompile(`(?i)\b(?:name|id)\s*=\s*["']?([^"'\s>]+)`)
	tagValueRe = regexp.MustCompile(`(?i)\b(?:value|content)\s*=\s*["']([^"']+)["']`)
	passwordRe = regexp.MustCompile(`(?i)\btype\s*=\s*["']?password\b`)
)

// maskPairs masks the values of sensitive names in JSON or a script, in place:
// everything else stays as it was sent. Values are left if is refuses them.
func (b *secretBox) maskPairs(body string, is func(value string) bool) string {
	body = replaceGroup(pairRe, body, func(m []string) string {
		name, value := unquote(m[1]), unquote(m[2])
		if sensitiveName(name) && is(value) {
			return b.mask(value)
		}
		return m[2]
	})
	body = replaceGroup(codeRe, body, func(m []string) string { return b.mask(m[1]) })
	return replaceGroup(assignRe, body, func(m []string) string {
		if sensitiveName(m[1]) && distinctive(m[2]) {
			return b.mask(m[2])
		}
		return m[2]
	})
}

// unquote returns the text that the inside of a JSON string stands for.
func unquote(s string) string {
	var out string
	if json.Unmarshal([]byte(`"`+s+`"`), &out) == nil {
		return out
	}
	return s
}

// replaceGroup replaces the last group of every match of re by what fn makes of
// the match.
func replaceGroup(re *regexp.Regexp, s string, fn func(groups []string) string) string {
	var out strings.Builder
	at := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		groups := make([]string, len(m)/2)
		for i := range groups {
			groups[i] = s[m[2*i]:m[2*i+1]]
		}
		start, end := m[len(m)-2], m[len(m)-1]
		out.WriteString(s[at:start])
		out.WriteString(fn(groups))
		at = end
	}
	if at == 0 {
		return s
	}
	out.WriteString(s[at:])
	return out.String()
}

// splitMessage splits raw at the blank line, tolerating bare-LF messages.
func splitMessage(raw string) (head, body, sep string) {
	if h, bd, ok := strings.Cut(raw, "\r\n\r\n"); ok {
		return h, bd, "\r\n\r\n"
	}
	if h, bd, ok := strings.Cut(raw, "\n\n"); ok {
		return strings.ReplaceAll(h, "\n", "\r\n"), bd, "\r\n\r\n"
	}
	return raw, "", ""
}

func headerValue(head, name string) string {
	for _, line := range strings.Split(head, "\r\n")[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
