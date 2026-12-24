// Package rawtext turns raw HTTP messages into text to show and edit in a text
// box, and that text back into the exact bytes.
//
// A text box keeps neither carriage returns nor bytes that aren't text. So:
//
//   - the lines of the head end in a newline alone, since they always end in
//     CRLF on the wire;
//   - in the body, a carriage return is shown as ␍, so a line of a multipart
//     body ends in ␍ and a newline, and other control characters likewise as
//     their pictures (␀, ␛);
//   - a byte that isn't valid UTF-8 is shown as a character of a private-use
//     range that stands for it;
//   - longer binary data, such as an uploaded image, is left out: a placeholder
//     like [[KANCA_DATA_1f2e3d4c5b6a: 48213 bytes]] stands for it, and may be
//     moved or copied to another message.
package rawtext

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	// rawByte+b stands for the byte b.
	rawByte = 0xF700
	// picture+c is the picture of the control character c.
	picture    = 0x2400
	pictureDEL = 0x2421

	placeholder = "[[KANCA_DATA_"
	// maxRemembered is how much binary data placeholders can stand for. Beyond
	// it the data seen first is forgotten.
	maxRemembered = 256 << 20
	// minData is how long binary data has to be for a placeholder.
	minData = 64
	// textRun is how much text in a row means that binary data has ended. The
	// boundary after a file in a multipart body is longer than that.
	textRun = 24
)

var placeholderRe = regexp.MustCompile(`\[\[KANCA_DATA_([0-9a-f]{12})[^\]\n]*\]\]`)

// Codec converts messages to text and back. It remembers the binary data that
// placeholders stand for. The zero value is ready to use.
type Codec struct {
	mu    sync.Mutex
	data  map[string][]byte
	keys  []string // oldest first
	bytes int
}

// Encode returns raw as text. The Codec refers to binary data in raw instead of
// copying it, so raw must not be modified afterwards.
func (c *Codec) Encode(raw []byte) string {
	head, body, whole := split(raw)
	var b strings.Builder
	b.Grow(len(raw) + len(raw)/16)
	for i, line := range bytes.Split(head, []byte("\n")) {
		if i > 0 {
			b.WriteByte('\n')
		}
		encode(&b, bytes.TrimSuffix(line, []byte("\r")))
	}
	if !whole {
		return b.String()
	}
	b.WriteString("\n\n")
	for len(body) > 0 {
		start, end := nextData(body)
		encode(&b, body[:start])
		if data := body[start:end]; len(data) > 0 {
			b.WriteString(c.remember(data))
		}
		body = body[end:]
	}
	return b.String()
}

// View returns raw as text that is only to be read: line endings are plain
// newlines, bytes that aren't text are shown as \uFFFD, and only the size of
// binary data is given.
func View(raw []byte) string {
	_, body, whole := split(raw)
	if !whole {
		body = raw // not a message, but the content of one
	}
	var b strings.Builder
	b.Grow(len(raw))
	view(&b, raw[:len(raw)-len(body)])
	for len(body) > 0 {
		start, end := nextData(body)
		view(&b, body[:start])
		if n := end - start; n > 0 {
			fmt.Fprintf(&b, "[%d bytes of binary data]", n)
		}
		body = body[end:]
	}
	return b.String()
}

func view(b *strings.Builder, raw []byte) {
	for i := 0; i < len(raw); {
		r, size := rune(raw[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRune(raw[i:])
		}
		switch {
		case r == '\r' && i+1 < len(raw) && raw[i+1] == '\n':
		case r == '\n' || r == '\t':
			b.WriteByte(byte(r))
		case r < 0x20:
			b.WriteRune(picture + r)
		case r == 0x7F:
			b.WriteRune(pictureDEL)
		default:
			b.WriteRune(r)
		}
		i += size
	}
}

// Decode returns the message that text describes. The lines of the head, and
// those that frame the parts of a multipart body, get the CRLF they need. It
// fails if text has a placeholder that stands for nothing.
func (c *Codec) Decode(text string) ([]byte, error) {
	head, body, whole := splitText(text)
	var out bytes.Buffer
	out.Grow(len(text) + 64)
	for i, line := range strings.Split(head, "\n") {
		if i > 0 {
			out.WriteString("\r\n")
		}
		decode(&out, strings.TrimSuffix(line, "\r"))
	}
	if !whole {
		return out.Bytes(), nil
	}
	out.WriteString("\r\n\r\n")
	boundary := multipartBoundary(out.Bytes())
	at := out.Len()
	for {
		m := placeholderRe.FindStringSubmatchIndex(body)
		if m == nil {
			break
		}
		decode(&out, body[:m[0]])
		c.mu.Lock()
		data, ok := c.data[body[m[2]:m[3]]]
		c.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("%s stands for binary data that Kanca no longer has; open the request again", body[m[0]:m[1]])
		}
		out.Write(data)
		body = body[m[1]:]
	}
	if i := strings.Index(body, placeholder); i >= 0 {
		end := min(len(body), i+len(placeholder)+30)
		return nil, fmt.Errorf("a placeholder for binary data was changed: %q; undo that, or delete it", body[i:end])
	}
	decode(&out, body)
	if boundary != "" {
		return append(out.Bytes()[:at:at], frame(out.Bytes()[at:], boundary)...), nil
	}
	return out.Bytes(), nil
}

// Edited returns the message that text describes, where text started as
// Encode(original). If it is unchanged, that is original itself, including
// what the text doesn't show.
func (c *Codec) Edited(original []byte, text string) ([]byte, error) {
	// Text boxes turn every line ending into a newline.
	if strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text) == c.Encode(original) {
		return original, nil
	}
	return c.Decode(text)
}

// remember returns the placeholder for data.
func (c *Codec) remember(data []byte) string {
	sum := sha256.Sum256(data)
	key := hex.EncodeToString(sum[:6])
	c.mu.Lock()
	if _, known := c.data[key]; !known {
		if c.data == nil {
			c.data = make(map[string][]byte)
		}
		c.data[key] = data
		c.keys = append(c.keys, key)
		c.bytes += len(data)
		for c.bytes > maxRemembered && len(c.keys) > 1 {
			c.bytes -= len(c.data[c.keys[0]])
			delete(c.data, c.keys[0])
			c.keys = c.keys[1:]
		}
	}
	c.mu.Unlock()
	return fmt.Sprintf("%s%s: %d bytes]]", placeholder, key, len(data))
}

// split divides a message at its first blank line, which is in neither part.
// whole is false if there is none.
func split(raw []byte) (head, body []byte, whole bool) {
	crlf := bytes.Index(raw, []byte("\r\n\r\n"))
	lf := bytes.Index(raw, []byte("\n\n"))
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return raw[:crlf], raw[crlf+4:], true
	case lf >= 0:
		return raw[:lf], raw[lf+2:], true
	}
	return raw, nil, false
}

// splitText is split for text, where a line may end in either way.
func splitText(text string) (head, body string, whole bool) {
	for at := 0; ; {
		i := strings.IndexByte(text[at:], '\n')
		if i < 0 {
			return text, "", false
		}
		at += i + 1
		rest := text[at:]
		if strings.HasPrefix(rest, "\n") || strings.HasPrefix(rest, "\r\n") {
			return text[:at-1], rest[strings.IndexByte(rest, '\n')+1:], true
		}
	}
}

// isData reports whether a decoded character isn't text. A carriage return
// is: it ends lines.
func isData(r rune, size int) bool {
	return r == utf8.RuneError && size == 1 || r < 0x20 && r != '\n' && r != '\t' && r != '\r' || r == 0x7F
}

// nextData finds the first stretch of binary data in b that is worth a
// placeholder, or returns len(b) twice.
func nextData(b []byte) (start, end int) {
	start = -1
	last := 0 // where the data seen so far ends
	for i := 0; i < len(b); {
		r, size := rune(b[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRune(b[i:])
		}
		if isData(r, size) {
			if start < 0 {
				start = i
			}
			last = i + size
		} else if start >= 0 && i+size-last >= textRun {
			if last-start >= minData {
				return start, last
			}
			start = -1
		}
		i += size
	}
	if start >= 0 && last-start >= minData {
		return start, last
	}
	return len(b), len(b)
}

// encode writes b, a line of the head or a part of the body.
func encode(b *strings.Builder, raw []byte) {
	for i := 0; i < len(raw); {
		r, size := rune(raw[i]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRune(raw[i:])
		}
		switch {
		case r == '\n' || r == '\t':
			b.WriteByte(byte(r))
		case r < 0x20:
			b.WriteRune(picture + r)
		case r == 0x7F:
			b.WriteRune(pictureDEL)
		case r == utf8.RuneError && size == 1,
			r >= picture && r <= pictureDEL, r >= rawByte && r <= rawByte+0xFF, // would be read as something else
			r == '[' && bytes.HasPrefix(raw[i:], []byte(placeholder)):
			for _, c := range raw[i : i+size] {
				b.WriteRune(rawByte + rune(c))
			}
		default:
			b.Write(raw[i : i+size])
		}
		i += size
	}
}

// decode writes the bytes that text stands for.
func decode(out *bytes.Buffer, text string) {
	for i, r := range text {
		switch {
		case r >= rawByte && r <= rawByte+0xFF:
			out.WriteByte(byte(r - rawByte))
		case r >= picture && r < picture+0x20:
			out.WriteByte(byte(r - picture))
		case r == pictureDEL:
			out.WriteByte(0x7F)
		case r == utf8.RuneError:
			_, size := utf8.DecodeRuneInString(text[i:])
			out.WriteString(text[i : i+size])
		default:
			out.WriteRune(r)
		}
	}
}

// multipartBoundary returns what the parts of a message's body are divided by,
// or "" if it isn't multipart.
func multipartBoundary(head []byte) string {
	for _, line := range strings.Split(string(head), "\r\n") {
		name, value, _ := strings.Cut(line, ":")
		if textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)) != "Content-Type" {
			continue
		}
		if kind, params, err := mime.ParseMediaType(value); err == nil && strings.HasPrefix(kind, "multipart/") {
			return params["boundary"]
		}
	}
	return ""
}

// frame gives the lines around the parts of a multipart body the CRLF they
// need. Pressing Enter in a text box makes a newline, which servers don't take
// for one there.
func frame(body []byte, boundary string) []byte {
	delimiter := []byte("--" + boundary)
	out := make([]byte, 0, len(body)+64)
	header := false // among the headers of a part
	for len(body) > 0 {
		line, rest := body, []byte(nil)
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, rest = body[:i+1], body[i+1:]
		}
		text := bytes.TrimRight(line, "\r\n")
		after, divides := bytes.CutPrefix(text, delimiter)
		if after = bytes.TrimRight(after, " \t"); divides && (len(after) == 0 || string(after) == "--") {
			// The line break before a delimiter is part of it.
			if n := len(out); n > 0 && out[n-1] == '\n' && (n == 1 || out[n-2] != '\r') {
				out = append(out[:n-1], '\r', '\n')
			}
			header = true
		} else {
			divides = false
		}
		if (divides || header) && bytes.HasSuffix(line, []byte("\n")) && !bytes.HasSuffix(line, []byte("\r\n")) {
			line = append(line[:len(line)-1:len(line)-1], '\r', '\n')
		}
		out = append(out, line...)
		if !divides && len(text) == 0 {
			header = false
		}
		body = rest
	}
	return out
}

// FixLength returns raw with a Content-Length that matches its body, added if
// there is a body and nothing says how long it is. A message with several, or
// with a Transfer-Encoding, is meant to be that way and stays as it is.
func FixLength(raw []byte) []byte {
	head, body, whole := split(raw)
	lines := bytes.Split(head, []byte("\n"))
	found := -1
	for i, line := range lines[1:] {
		name, _, _ := bytes.Cut(line, []byte(":"))
		switch strings.ToLower(string(bytes.TrimSpace(name))) {
		case "transfer-encoding":
			return raw
		case "content-length":
			if found >= 0 {
				return raw
			}
			found = i + 1
		}
	}
	length := strconv.Itoa(len(body))
	switch {
	case found >= 0:
		name, value, _ := bytes.Cut(lines[found], []byte(":"))
		if string(bytes.TrimSpace(value)) == length {
			return raw
		}
		end := ""
		if bytes.HasSuffix(value, []byte("\r")) {
			end = "\r"
		}
		lines[found] = []byte(string(name) + ": " + length + end)
	case len(body) == 0:
		return raw
	default:
		if bytes.HasSuffix(raw[:len(head)+2], []byte("\r\n")) {
			lines[len(lines)-1] = append(bytes.Clone(lines[len(lines)-1]), '\r')
		}
		lines = append(lines, []byte("Content-Length: "+length))
	}
	fixed := bytes.Join(lines, []byte("\n"))
	if whole {
		fixed = append(fixed, raw[len(head):len(raw)-len(body)]...)
	}
	return append(fixed, body...)
}
