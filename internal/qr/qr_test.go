package qr

import (
	"errors"
	"strings"
	"testing"
)

// Golden symbols from the Python qrcode library (byte mode, level L, the
// same version and mask), so the data layout, Reed-Solomon codewords and
// format bits are checked against an independent encoder bit for bit.
var golden = []struct {
	text      string
	ver, mask int
	rows      string
}{
	{"hello", 1, 3, `
#######.#.###.#######
#.....#...##..#.....#
#.###.#.##.#..#.###.#
#.###.#.##..#.#.###.#
#.###.#.#..#..#.###.#
#.....#..####.#.....#
#######.#.#.#.#######
...........##........
####..#.######..###.#
#.###...##.####..##.#
####..#.#.##.......##
..#.##...###..####.#.
..##..###...#..#....#
........#..#..#...#..
#######..####..#.....
#.....#..##....#####.
#.###.#..#..#########
#.###.#.##.#..#.####.
#.###.#.#...#.##..#..
#.....#.#....#.##...#
#######.#.#..#.#..#..`},
	{"http://192.168.1.20:8080/", 2, 5, `
#######....###..#.#######
#.....#..##..#....#.....#
#.###.#.....#...#.#.###.#
#.###.#.#...#####.#.###.#
#.###.#.##....#...#.###.#
#.....#....##...#.#.....#
#######.#.#.#.#.#.#######
..........##.............
##...###.#.#.#.##...##...
.....#..##..##.###..####.
#..####.#.#..#.#..##.#.##
...#.....#..#..##...##..#
...#..#..#.##.#.###.....#
#...#........###.......#.
#...#########..#.#.#.#.##
#.#......#.#..#.#...#.#.#
#.##.####..###..#####.#..
........###.#.###...#.#..
#######.#.##.##.#.#.##..#
#.....#.####....#...#..##
#.###.#..#.###.########..
#.###.#...####....##.#.##
#.###.#..##.#....#....#.#
#.....#.##..#..##.###...#
#######.#..#..###.#..#..#`},
}

func render(m [][]bool) string {
	var b strings.Builder
	for _, row := range m {
		b.WriteByte('\n')
		for _, d := range row {
			if d {
				b.WriteByte('#')
			} else {
				b.WriteByte('.')
			}
		}
	}
	return b.String()
}

func TestMatchesIndependentEncoder(t *testing.T) {
	for _, g := range golden {
		if got := render(encodeWithMask(g.text, g.ver, g.mask)); got != g.rows {
			t.Errorf("%q (v%d mask %d) differs from the reference:%s\nwant:%s", g.text, g.ver, g.mask, got, g.rows)
		}
	}
}

func TestPicksSmallestVersion(t *testing.T) {
	for _, c := range []struct {
		n, ver int
	}{{1, 1}, {17, 1}, {18, 2}, {32, 2}, {33, 3}, {53, 3}, {54, 4}, {78, 4}, {79, 5}, {106, 5}} {
		m, err := Encode(strings.Repeat("a", c.n))
		if err != nil {
			t.Fatalf("%d bytes: %v", c.n, err)
		}
		if got := (len(m) - 17) / 4; got != c.ver {
			t.Errorf("%d bytes: version %d, want %d", c.n, got, c.ver)
		}
	}
}

func TestRefusesTooLongAndEmpty(t *testing.T) {
	if _, err := Encode(strings.Repeat("a", 107)); !errors.Is(err, ErrTooLong) {
		t.Errorf("107 bytes: err = %v, want ErrTooLong", err)
	}
	if _, err := Encode(""); err == nil {
		t.Error("empty text should be refused")
	}
}

// formatWords are the 15-bit format words a level-L symbol may carry, one per
// mask.
func formatWords() map[int]int {
	out := map[int]int{}
	for mask := 0; mask < 8; mask++ {
		data := 0b01<<3 | mask
		rem := data
		for i := 0; i < 10; i++ {
			rem = (rem << 1) ^ ((rem >> 9) * 0x537)
		}
		out[(data<<10|rem)^0x5412] = mask
	}
	return out
}

// readFormat reads the format bits back from the copy around the top-left
// finder.
func readFormat(m [][]bool) int {
	bits := 0
	set := func(i int, dark bool) {
		if dark {
			bits |= 1 << uint(i)
		}
	}
	for i := 0; i <= 5; i++ {
		set(i, m[i][8])
	}
	set(6, m[7][8])
	set(7, m[8][8])
	set(8, m[8][7])
	for i := 9; i < 15; i++ {
		set(i, m[8][14-i])
	}
	return bits
}

func TestEncodeWritesConsistentFormatAndMask(t *testing.T) {
	words := formatWords()
	for _, text := range []string{"A", "hello", "http://10.0.0.5:8080/", strings.Repeat("z", 100)} {
		m, err := Encode(text)
		if err != nil {
			t.Fatal(err)
		}
		mask, ok := words[readFormat(m)]
		if !ok {
			t.Fatalf("%q: format bits are not a valid level-L word", text)
		}
		// The chosen mask, applied by hand, must give the same symbol.
		v := (len(m) - 17) / 4
		if render(encodeWithMask(text, v, mask)) != render(m) {
			t.Errorf("%q: symbol doesn't match mask %d named in its format bits", text, mask)
		}
		if !m[len(m)-8][8] {
			t.Errorf("%q: the dark module is missing", text)
		}
	}
}

func TestSVG(t *testing.T) {
	svg, err := SVG("http://192.168.1.20:8080/", 4)
	if err != nil {
		t.Fatal(err)
	}
	// Version 2 is 25 modules, plus a 4-module quiet zone on each side.
	for _, want := range []string{`viewBox="0 0 33 33"`, `width="132"`, `<rect width="33" height="33" fill="#fff"/>`, `fill="#000"`} {
		if !strings.Contains(svg, want) {
			t.Errorf("SVG lacks %s", want)
		}
	}
	if _, err := SVG("", 4); err == nil {
		t.Error("SVG of empty text should fail")
	}
}
