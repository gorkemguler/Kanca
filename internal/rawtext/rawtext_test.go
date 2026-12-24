package rawtext

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

// textBox does to text what a text box does.
func textBox(text string) string {
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
}

func png(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	b := []byte("\x89PNG\r\n\x1a\n")
	for len(b) < n {
		b = append(b, byte(r.Uint32()))
	}
	return b
}

func TestTextReadsLikeTheMessage(t *testing.T) {
	var c Codec
	for raw, want := range map[string]string{
		"GET / HTTP/1.1\r\nHost: a\r\n\r\n":                      "GET / HTTP/1.1\nHost: a\n\n",
		"POST / HTTP/1.1\r\nHost: a\r\n\r\n{\n\t\"ş\": \"🙂\"\n}": "POST / HTTP/1.1\nHost: a\n\n{\n\t\"ş\": \"🙂\"\n}",
		"POST / HTTP/1.1\r\n\r\none\r\ntwo\x00\x1b\x7f":          "POST / HTTP/1.1\n\none␍\ntwo␀␛␡",
		"GET / HTTP/1.1": "GET / HTTP/1.1",
	} {
		if got := c.Encode([]byte(raw)); got != want {
			t.Errorf("Encode(%q)\n got %q\nwant %q", raw, got, want)
		}
	}
}

// Whatever is captured, sending the text of it sends the same bytes, also when
// something else was edited.
func TestTextGivesTheSameBytes(t *testing.T) {
	var c Codec
	upload := "POST /up HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=----Form7\r\n\r\n" +
		"------Form7\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nline one\r\nline two\n\r\n" +
		"------Form7\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" +
		string(png(5000)) + "\r\n------Form7--\r\n"
	for name, raw := range map[string]string{
		"an upload":       upload,
		"no body":         "GET /?q=%00 HTTP/1.1\r\nHost: a\r\n\r\n",
		"no blank line":   "GET / HTTP/1.1\r\nHost: a",
		"a stray return":  "POST / HTTP/1.1\r\n\r\na\rb\r\r\n\n\r",
		"its own signs":   "POST / HTTP/1.1\r\n\r\n␍␀ \uf780\uf7ff [[KANCA_DATA_0123456789ab: 5 bytes]]",
		"other charsets":  "POST / HTTP/1.1\r\nX: \xfe\x01\r\n\r\nad=G\xf6rkem&\xc4\xb1=\xc4",
		"all bytes":       "POST / HTTP/1.1\r\n\r\n" + string(allBytes()),
		"short binary":    "POST / HTTP/1.1\r\n\r\n\x08\x96\x01\x12\x07testing\x1a\x02\x08\x01",
		"blank lines":     "POST / HTTP/1.1\r\n\r\n\n\r\n\r\n\n\n",
		"an odd boundary": "POST / HTTP/1.1\r\nContent-Type: multipart/mixed; boundary=\r\n\r\n--\nx",
	} {
		text := textBox(c.Encode([]byte(raw)))
		got, err := c.Decode(text)
		if err != nil || string(got) != raw {
			t.Errorf("%s:\n got %.200q (%v)\nwant %.200q", name, got, err, raw)
		}
		if got, err := c.Edited([]byte(raw), text); err != nil || string(got) != raw {
			t.Errorf("%s, unchanged: got %.200q (%v)", name, got, err)
		}
		edited, err := c.Decode(strings.Replace(text, "/", "/x/", 1))
		if want := strings.Replace(raw, "/", "/x/", 1); err != nil || string(edited) != want {
			t.Errorf("%s, edited: got %.200q (%v)", name, edited, err)
		}
	}

	text := c.Encode([]byte(upload))
	if !strings.Contains(text, "image/png␍\n␍\n[[KANCA_DATA_") || !strings.Contains(text, " bytes]]␍\n------Form7--␍\n") || len(text) > 600 {
		t.Errorf("the image should be a placeholder, got\n%.900s", text)
	}
	// What isn't shown is kept too, as long as nothing was changed.
	bare := []byte("GET / HTTP/1.1\nHost: a\n\n")
	if got, _ := c.Edited(bare, textBox(c.Encode(bare))); !bytes.Equal(got, bare) {
		t.Errorf("unchanged, but got %q", got)
	}
}

func allBytes() []byte {
	b := make([]byte, 0, 256*3)
	for i := range 256 {
		b = append(b, byte(i), 'a', byte(255-i))
	}
	return b
}

func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("a\r\nb\x00\xff"))
	f.Add(png(300))
	f.Add([]byte("␍\uf7c3[[KANCA_DATA_\xf0\x9f\x99"))
	var c Codec
	f.Fuzz(func(t *testing.T, body []byte) {
		raw := append([]byte("POST / HTTP/1.1\r\nHost: a\r\n\r\n"), body...)
		text := c.Encode(raw)
		if textBox(text) != text {
			t.Fatalf("a text box would change %q", text)
		}
		if got, err := c.Decode(text); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%q became %q (%v)", raw, got, err)
		}
	})
}

func TestRandomBodiesSurvive(t *testing.T) {
	var c Codec
	r := rand.New(rand.NewPCG(3, 4))
	pieces := [][]byte{[]byte("\r\n"), []byte("\n"), []byte("text "), []byte("ğ"), []byte("␍"), {0}, {0xff}, {0xf0, 0x9f}, png(100), []byte("[["), []byte("[[KANCA_DATA_")}
	for range 3000 {
		raw := []byte("POST / HTTP/1.1\r\nHost: a\r\n\r\n")
		for range r.IntN(12) {
			raw = append(raw, pieces[r.IntN(len(pieces))]...)
		}
		if got, err := c.Decode(textBox(c.Encode(raw))); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%q became %q (%v)", raw, got, err)
		}
	}
}

func TestPlaceholdersCanMoveButNotBreak(t *testing.T) {
	var c Codec
	image := png(1000)
	text := c.Encode(append([]byte("PUT /a.png HTTP/1.1\r\n\r\n"), image...))
	_, mark, _ := strings.Cut(text, "\n\n")
	got, err := c.Decode("POST /other HTTP/1.1\n\nbefore " + mark + mark + " after")
	if want := "POST /other HTTP/1.1\r\n\r\nbefore " + string(image) + string(image) + " after"; err != nil || string(got) != want {
		t.Fatalf("got %.100q, %v", got, err)
	}
	for _, broken := range []string{strings.TrimSuffix(mark, "]"), strings.Replace(mark, "DATA_", "DATA_0", 1), "[[KANCA_DATA_000000000000: 5 bytes]]"} {
		if got, err := c.Decode("POST / HTTP/1.1\n\n" + broken); err == nil {
			t.Errorf("%s was sent as %.80q", broken, got)
		}
	}
}

// Someone who adds a part by hand types plain newlines.
func TestMultipartLinesGetTheirCRLF(t *testing.T) {
	var c Codec
	got, err := c.Decode("POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n" +
		"--B\nContent-Disposition: form-data; name=\"a\"\n\none\ntwo\n--B␍\nContent-Disposition: form-data; name=\"b\"␍\n␍\n--Bother\n--B--\n")
	want := "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n" +
		"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\ntwo\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n--Bother\r\n--B--\r\n"
	if err != nil || string(got) != want {
		t.Fatalf("got  %q (%v)\nwant %q", got, err, want)
	}
}

func TestFixLength(t *testing.T) {
	for raw, want := range map[string]string{
		"POST / HTTP/1.1\r\ncontent-length: 3\r\nX: 1\r\n\r\nabcdef":              "POST / HTTP/1.1\r\ncontent-length: 6\r\nX: 1\r\n\r\nabcdef",
		"POST / HTTP/1.1\r\nX: 1\r\nContent-Length:3\r\n\r\nabcdef":               "POST / HTTP/1.1\r\nX: 1\r\nContent-Length: 6\r\n\r\nabcdef",
		"POST / HTTP/1.1\r\nHost: a\r\n\r\nabc":                                   "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
		"POST / HTTP/1.1\nHost: a\n\nabc":                                         "POST / HTTP/1.1\nHost: a\nContent-Length: 3\n\nabc",
		"POST / HTTP/1.1\r\nContent-Length: 3":                                    "POST / HTTP/1.1\r\nContent-Length: 0",
		"GET / HTTP/1.1\r\nHost: a\r\n\r\n":                                       "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc":                         "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n":          "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nabcdef": "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nabcdef",
		"POST / HTTP/1.1": "POST / HTTP/1.1",
	} {
		raw := []byte(raw)
		before := string(raw)
		if got := FixLength(raw); string(got) != want {
			t.Errorf("FixLength(%q)\n got %q\nwant %q", raw, got, want)
		}
		if string(raw) != before {
			t.Errorf("%q was modified in place", before)
		}
	}
}

func TestViewIsReadable(t *testing.T) {
	image := png(3000)
	raw := "HTTP/1.1 200 OK\r\nX: \xfe\r\n\r\none\r\ntwo\x00\n\rand then a file that isn't text: " + string(image)
	got := View([]byte(raw))
	if want := "HTTP/1.1 200 OK\nX: \uFFFD\n\none\ntwo␀\n␍and then a file that isn't text: "; !strings.HasPrefix(got, want) || !strings.HasSuffix(got, " bytes of binary data]") || len(got) > len(want)+40 {
		t.Fatalf("got %q", got)
	}
	if !utf8.ValidString(View(allBytes())) {
		t.Fatal("not valid text")
	}
}
