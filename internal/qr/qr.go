// Package qr encodes short text, such as a URL, as a QR code (ISO/IEC 18004)
// with no dependencies. It covers what Kanca needs to show a phone where to
// connect: byte mode, error correction level L, versions 1 to 5 (up to 106
// bytes). The mask is chosen by the standard's penalty rules.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// version describes one QR version at error correction level L, where
// versions 1 to 5 hold their data in a single Reed-Solomon block.
type version struct {
	dataCodewords int
	ecCodewords   int
	alignment     int // centre of the alignment pattern; 0 for version 1
}

var versions = [...]version{
	1: {19, 7, 0},
	2: {34, 10, 18},
	3: {55, 15, 22},
	4: {80, 20, 26},
	5: {108, 26, 30},
}

// maxVersion is the largest version supported.
const maxVersion = 5

// capacity is how many bytes version v holds in byte mode: the data
// codewords minus the 4-bit mode and 8-bit count, rounded down.
func capacity(v int) int { return (versions[v].dataCodewords*8 - 12) / 8 }

// ErrTooLong is returned for text that doesn't fit the largest version.
var ErrTooLong = errors.New("qr: text too long")

// Encode returns the QR code for text as a square matrix, indexed [row][col],
// true for a dark module. The quiet zone is not included. Empty text is
// refused: some scanners report nothing for it.
func Encode(text string) ([][]bool, error) {
	if text == "" {
		return nil, errors.New("qr: empty text")
	}
	v := 0
	for c := 1; c <= maxVersion; c++ {
		if len(text) <= capacity(c) {
			v = c
			break
		}
	}
	if v == 0 {
		return nil, fmt.Errorf("%w: %d bytes, at most %d", ErrTooLong, len(text), capacity(maxVersion))
	}
	s := newSymbol(v)
	s.drawCodewords(codewords(text, v))

	best, bestScore := 0, -1
	for mask := 0; mask < 8; mask++ {
		s.applyMask(mask)
		s.drawFormat(mask)
		if score := penalty(s.modules); bestScore < 0 || score < bestScore {
			best, bestScore = mask, score
		}
		s.applyMask(mask) // XOR again to undo
	}
	s.applyMask(best)
	s.drawFormat(best)
	return s.modules, nil
}

// encodeWithMask is Encode with a fixed mask, for tests that compare the
// symbol against another encoder's.
func encodeWithMask(text string, v, mask int) [][]bool {
	s := newSymbol(v)
	s.drawCodewords(codewords(text, v))
	s.applyMask(mask)
	s.drawFormat(mask)
	return s.modules
}

// SVG renders text as a QR code in SVG, with the 4-module quiet zone the
// standard asks for. scale is the size of one module in pixels.
func SVG(text string, scale int) (string, error) {
	m, err := Encode(text)
	if err != nil {
		return "", err
	}
	if scale < 1 {
		scale = 1
	}
	const quiet = 4
	n := len(m) + 2*quiet
	var path strings.Builder
	for y, row := range m {
		for x, dark := range row {
			if dark {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path d="%s" fill="#000"/></svg>`,
		n*scale, n*scale, n, n, n, n, path.String()), nil
}

// ---- data ------------------------------------------------------------------

// codewords builds the data codewords for text in byte mode, pads them to the
// version's capacity and appends the error correction codewords.
func codewords(text string, v int) []byte {
	var bits bitBuffer
	bits.append(0b0100, 4) // byte mode
	bits.append(uint(len(text)), 8)
	for i := 0; i < len(text); i++ {
		bits.append(uint(text[i]), 8)
	}
	capBits := versions[v].dataCodewords * 8
	term := capBits - len(bits)
	if term > 4 {
		term = 4
	}
	bits.append(0, term)
	if r := len(bits) % 8; r != 0 {
		bits.append(0, 8-r)
	}
	for pad := uint(0xEC); len(bits) < capBits; pad ^= 0xEC ^ 0x11 {
		bits.append(pad, 8)
	}
	data := bits.bytes()
	return append(data, rsRemainder(data, rsDivisor(versions[v].ecCodewords))...)
}

type bitBuffer []bool

func (b *bitBuffer) append(val uint, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, (val>>uint(i))&1 == 1)
	}
}

func (b bitBuffer) bytes() []byte {
	out := make([]byte, len(b)/8)
	for i, bit := range b {
		if bit {
			out[i/8] |= 1 << (7 - uint(i%8))
		}
	}
	return out
}

// ---- Reed-Solomon over GF(2^8), polynomial 0x11D --------------------------

func gfMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= (int(y) >> uint(i) & 1) * int(x)
	}
	return byte(z)
}

// rsDivisor returns the generator polynomial of the given degree, highest
// coefficient first and the leading 1 dropped.
func rsDivisor(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range result {
			result[j] = gfMul(result[j], root)
			if j+1 < len(result) {
				result[j] ^= result[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return result
}

func rsRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i := range result {
			result[i] ^= gfMul(divisor[i], factor)
		}
	}
	return result
}

// ---- symbol ----------------------------------------------------------------

type symbol struct {
	size       int
	modules    [][]bool // [y][x], true = dark
	isFunction [][]bool
}

func newSymbol(v int) *symbol {
	size := 17 + 4*v
	s := &symbol{size: size, modules: grid(size), isFunction: grid(size)}
	for i := 0; i < size; i++ {
		s.setFunction(6, i, i%2 == 0) // timing patterns
		s.setFunction(i, 6, i%2 == 0)
	}
	s.drawFinder(3, 3)
	s.drawFinder(size-4, 3)
	s.drawFinder(3, size-4)
	if a := versions[v].alignment; a != 0 {
		s.drawAlignment(a, a) // versions 2-5 have just the one
	}
	s.drawFormat(0) // reserves the format areas; redrawn once the mask is known
	return s
}

func grid(n int) [][]bool {
	g := make([][]bool, n)
	for i := range g {
		g[i] = make([]bool, n)
	}
	return g
}

func (s *symbol) setFunction(x, y int, dark bool) {
	s.modules[y][x] = dark
	s.isFunction[y][x] = true
}

// drawFinder draws a finder pattern centred on (x, y) with its separator.
func (s *symbol) drawFinder(x, y int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			xx, yy := x+dx, y+dy
			if xx < 0 || xx >= s.size || yy < 0 || yy >= s.size {
				continue
			}
			d := max(abs(dx), abs(dy))
			s.setFunction(xx, yy, d != 2 && d != 4)
		}
	}
}

func (s *symbol) drawAlignment(x, y int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			s.setFunction(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
		}
	}
}

// drawFormat writes the 15 format bits (level L, the mask, BCH code) in both
// places, plus the dark module.
func (s *symbol) drawFormat(mask int) {
	data := 0b01<<3 | mask // 01 = level L
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>uint(i))&1 == 1 }

	for i := 0; i <= 5; i++ {
		s.setFunction(8, i, bit(i))
	}
	s.setFunction(8, 7, bit(6))
	s.setFunction(8, 8, bit(7))
	s.setFunction(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		s.setFunction(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		s.setFunction(s.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		s.setFunction(8, s.size-15+i, bit(i))
	}
	s.setFunction(8, s.size-8, true) // the dark module
}

// drawCodewords places the codewords in the standard's zigzag, two columns at
// a time from the bottom right, skipping the vertical timing pattern. Modules
// left over (the remainder bits) stay light.
func (s *symbol) drawCodewords(data []byte) {
	i := 0
	for right := s.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := (right+1)&2 == 0
		for vert := 0; vert < s.size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if upward {
					y = s.size - 1 - vert
				}
				if s.isFunction[y][x] || i >= len(data)*8 {
					continue
				}
				s.modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 == 1
				i++
			}
		}
	}
}

// applyMask flips every data module the mask pattern selects. Applying the
// same mask twice undoes it.
func (s *symbol) applyMask(mask int) {
	for y := 0; y < s.size; y++ {
		for x := 0; x < s.size; x++ {
			if !s.isFunction[y][x] && maskBit(mask, x, y) {
				s.modules[y][x] = !s.modules[y][x]
			}
		}
	}
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// penalty scores a masked symbol by the standard's four rules; the encoder
// keeps the mask with the lowest score, which scans most reliably.
func penalty(m [][]bool) int {
	n := len(m)
	score := 0
	line := make([]bool, n)
	for _, vertical := range []bool{false, true} {
		for a := 0; a < n; a++ {
			for b := 0; b < n; b++ {
				if vertical {
					line[b] = m[b][a]
				} else {
					line[b] = m[a][b]
				}
			}
			score += runPenalty(line) + finderPenalty(line)
		}
	}
	for y := 0; y+1 < n; y++ {
		for x := 0; x+1 < n; x++ {
			c := m[y][x]
			if c == m[y][x+1] && c == m[y+1][x] && c == m[y+1][x+1] {
				score += 3
			}
		}
	}
	dark := 0
	for _, row := range m {
		for _, d := range row {
			if d {
				dark++
			}
		}
	}
	percent := dark * 100 / (n * n)
	score += abs(percent-50) / 5 * 10
	return score
}

// runPenalty is rule 1: five or more same-coloured modules in a row.
func runPenalty(line []bool) int {
	score, run := 0, 1
	for i := 1; i <= len(line); i++ {
		if i < len(line) && line[i] == line[i-1] {
			run++
			continue
		}
		if run >= 5 {
			score += 3 + run - 5
		}
		run = 1
	}
	return score
}

// finderPenalty is rule 3: a 1:1:3:1:1 dark-light pattern with four light
// modules on one side, which looks like a finder pattern to a scanner.
func finderPenalty(line []bool) int {
	pattern := []bool{true, false, true, true, true, false, true}
	score := 0
	for i := 0; i+len(pattern) <= len(line); i++ {
		match := true
		for j, p := range pattern {
			if line[i+j] != p {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if lightRun(line, i-4, i) || lightRun(line, i+len(pattern), i+len(pattern)+4) {
			score += 40
		}
	}
	return score
}

// lightRun reports whether line[from:to] is all light; modules outside the
// symbol count as light, as the quiet zone is.
func lightRun(line []bool, from, to int) bool {
	for i := from; i < to; i++ {
		if i >= 0 && i < len(line) && line[i] {
			return false
		}
	}
	return true
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
