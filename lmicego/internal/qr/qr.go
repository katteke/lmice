// Package qr makes QR codes (ISO/IEC 18004) for a terminal: the module
// grid of a text, and that grid drawn in half blocks. It encodes as Project
// Nayuki's qrcodegen does, which the Rust part used (encode_text): the
// smallest version that holds the text at error correction level Medium,
// raised to Quartile or High when that still fits, one segment (numeric,
// alphanumeric or bytes, the most compact the whole text allows), and the
// mask with the lowest penalty, so a text gives the same grid in both.
package qr

import (
	"math"
	"strings"
)

// Ecc is an error correction level.
type Ecc int

const (
	Low Ecc = iota
	Medium
	Quartile
	High
)

// formatBits are the level's two bits in the format information.
func (e Ecc) formatBits() int { return [...]int{1, 0, 3, 2}[e] }

var eccCodewordsPerBlock = [4][41]int{
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
	{-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
}

var numErrorCorrectionBlocks = [4][41]int{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
	{-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
	{-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
}

const (
	penaltyN1 = 3
	penaltyN2 = 3
	penaltyN3 = 40
	penaltyN4 = 10
)

const alphanumeric = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

// segment is one run of data in one mode.
type segment struct {
	mode   int    // 1 numeric, 2 alphanumeric, 4 bytes
	count  int    // characters (bytes for mode 4)
	bits   []bool // the data's bits
	ccbits [3]int // its character count's width by version group
}

func appendBits(bits []bool, value, n int) []bool {
	for i := n - 1; i >= 0; i-- {
		bits = append(bits, value>>i&1 != 0)
	}
	return bits
}

// segments is the text as one segment: numeric when it is all digits,
// alphanumeric when it is all of that set, else its bytes (none for "").
func segments(text string) []segment {
	if text == "" {
		return nil
	}
	if strings.Trim(text, "0123456789") == "" {
		var bits []bool
		for i := 0; i < len(text); i += 3 {
			n := min(3, len(text)-i)
			v := 0
			for _, c := range text[i : i+n] {
				v = v*10 + int(c-'0')
			}
			bits = appendBits(bits, v, n*3+1)
		}
		return []segment{{1, len(text), bits, [3]int{10, 12, 14}}}
	}
	alnum := true
	for _, c := range text {
		if !strings.ContainsRune(alphanumeric, c) {
			alnum = false
			break
		}
	}
	if alnum {
		var bits []bool
		i := 0
		for ; i+2 <= len(text); i += 2 {
			v := strings.IndexByte(alphanumeric, text[i])*45 + strings.IndexByte(alphanumeric, text[i+1])
			bits = appendBits(bits, v, 11)
		}
		if i < len(text) {
			bits = appendBits(bits, strings.IndexByte(alphanumeric, text[i]), 6)
		}
		return []segment{{2, len(text), bits, [3]int{9, 11, 13}}}
	}
	var bits []bool
	for i := 0; i < len(text); i++ {
		bits = appendBits(bits, int(text[i]), 8)
	}
	return []segment{{4, len(text), bits, [3]int{8, 16, 16}}}
}

func (s segment) countBits(version int) int { return s.ccbits[(version+7)/17] }

// totalBits is what the segments take at a version; -1 when a count does
// not fit its field.
func totalBits(segs []segment, version int) int {
	total := 0
	for _, s := range segs {
		cc := s.countBits(version)
		if s.count >= 1<<cc {
			return -1
		}
		total += 4 + cc + len(s.bits)
	}
	return total
}

func rawDataModules(ver int) int {
	result := (16*ver+128)*ver + 64
	if ver >= 2 {
		align := ver/7 + 2
		result -= (25*align-10)*align - 55
		if ver >= 7 {
			result -= 36
		}
	}
	return result
}

func dataCodewords(ver int, ecl Ecc) int {
	return rawDataModules(ver)/8 - eccCodewordsPerBlock[ecl][ver]*numErrorCorrectionBlocks[ecl][ver]
}

// code is a QR code being drawn.
type code struct {
	version, size int
	ecl           Ecc
	modules       []bool
	function      []bool
}

func (q *code) at(x, y int) bool { return q.modules[y*q.size+x] }

func (q *code) setFunction(x, y int, dark bool) {
	q.modules[y*q.size+x] = dark
	q.function[y*q.size+x] = true
}

// Rows is the text's module grid at error correction level ecl (raised when
// it costs no larger code), one string of 0 and 1 per row; nil when the
// text does not fit a QR code.
func Rows(text string, ecl Ecc) []string {
	segs := segments(text)
	version, used := 1, 0
	for ; ; version++ {
		used = totalBits(segs, version)
		if used >= 0 && used <= dataCodewords(version, ecl)*8 {
			break
		}
		if version >= 40 {
			return nil
		}
	}
	for _, better := range []Ecc{Medium, Quartile, High} {
		if used <= dataCodewords(version, better)*8 {
			ecl = better
		}
	}
	var bits []bool
	for _, s := range segs {
		bits = appendBits(bits, s.mode, 4)
		bits = appendBits(bits, s.count, s.countBits(version))
		bits = append(bits, s.bits...)
	}
	capacity := dataCodewords(version, ecl) * 8
	bits = appendBits(bits, 0, min(4, capacity-len(bits)))
	bits = appendBits(bits, 0, -len(bits)&7)
	for pad := 0xEC; len(bits) < capacity; pad ^= 0xEC ^ 0x11 {
		bits = appendBits(bits, pad, 8)
	}
	data := make([]byte, len(bits)/8)
	for i, bit := range bits {
		if bit {
			data[i>>3] |= 1 << (7 - i&7)
		}
	}
	q := &code{version: version, size: version*4 + 17, ecl: ecl}
	q.modules = make([]bool, q.size*q.size)
	q.function = make([]bool, q.size*q.size)
	q.drawFunctionPatterns()
	q.drawCodewords(q.addECCAndInterleave(data))
	mask, least := 0, math.MaxInt
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormatBits(m)
		if p := q.penalty(); p < least {
			mask, least = m, p
		}
		q.applyMask(m)
	}
	q.applyMask(mask)
	q.drawFormatBits(mask)
	rows := make([]string, q.size)
	for y := range rows {
		var row strings.Builder
		for x := 0; x < q.size; x++ {
			if q.at(x, y) {
				row.WriteByte('1')
			} else {
				row.WriteByte('0')
			}
		}
		rows[y] = row.String()
	}
	return rows
}

func (q *code) drawFunctionPatterns() {
	for i := 0; i < q.size; i++ {
		q.setFunction(6, i, i%2 == 0)
		q.setFunction(i, 6, i%2 == 0)
	}
	q.finder(3, 3)
	q.finder(q.size-4, 3)
	q.finder(3, q.size-4)
	pos := q.alignmentPositions()
	n := len(pos)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i == 0 && j == 0 || i == 0 && j == n-1 || i == n-1 && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.setFunction(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	q.drawFormatBits(0)
	q.drawVersion()
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (q *code) finder(x, y int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			dist := max(abs(dx), abs(dy))
			xx, yy := x+dx, y+dy
			if xx >= 0 && xx < q.size && yy >= 0 && yy < q.size {
				q.setFunction(xx, yy, dist != 2 && dist != 4)
			}
		}
	}
}

func (q *code) alignmentPositions() []int {
	if q.version == 1 {
		return nil
	}
	n := q.version/7 + 2
	step := (q.version*8 + n*3 + 5) / (n*4 - 4) * 2
	pos := make([]int, 0, n)
	for i := 0; i < n-1; i++ {
		pos = append(pos, q.size-7-i*step)
	}
	pos = append(pos, 6)
	for i, j := 0, len(pos)-1; i < j; i, j = i+1, j-1 {
		pos[i], pos[j] = pos[j], pos[i]
	}
	return pos
}

func bit(value, i int) bool { return value>>i&1 != 0 }

func (q *code) drawFormatBits(mask int) {
	data := q.ecl.formatBits()<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	for i := 0; i < 6; i++ {
		q.setFunction(8, i, bit(bits, i))
	}
	q.setFunction(8, 7, bit(bits, 6))
	q.setFunction(8, 8, bit(bits, 7))
	q.setFunction(7, 8, bit(bits, 8))
	for i := 9; i < 15; i++ {
		q.setFunction(14-i, 8, bit(bits, i))
	}
	for i := 0; i < 8; i++ {
		q.setFunction(q.size-1-i, 8, bit(bits, i))
	}
	for i := 8; i < 15; i++ {
		q.setFunction(8, q.size-15+i, bit(bits, i))
	}
	q.setFunction(8, q.size-8, true)
}

func (q *code) drawVersion() {
	if q.version < 7 {
		return
	}
	rem := q.version
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	bits := q.version<<12 | rem
	for i := 0; i < 18; i++ {
		a, b := q.size-11+i%3, i/3
		q.setFunction(a, b, bit(bits, i))
		q.setFunction(b, a, bit(bits, i))
	}
}

func rsMultiply(x, y int) int {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= (y >> i & 1) * x
	}
	return z
}

func rsDivisor(degree int) []int {
	result := make([]int, degree)
	result[degree-1] = 1
	root := 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			result[j] = rsMultiply(result[j], root)
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = rsMultiply(root, 2)
	}
	return result
}

func rsRemainder(data []byte, divisor []int) []byte {
	result := make([]int, len(divisor))
	for _, b := range data {
		factor := int(b) ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, d := range divisor {
			result[i] ^= rsMultiply(d, factor)
		}
	}
	out := make([]byte, len(result))
	for i, v := range result {
		out[i] = byte(v)
	}
	return out
}

func (q *code) addECCAndInterleave(data []byte) []byte {
	blocks := numErrorCorrectionBlocks[q.ecl][q.version]
	eccLen := eccCodewordsPerBlock[q.ecl][q.version]
	raw := rawDataModules(q.version) / 8
	short := blocks - raw%blocks
	shortLen := raw / blocks
	divisor := rsDivisor(eccLen)
	var all [][]byte
	k := 0
	for i := 0; i < blocks; i++ {
		n := shortLen - eccLen
		if i >= short {
			n++
		}
		block := append([]byte{}, data[k:k+n]...)
		k += n
		ecc := rsRemainder(block, divisor)
		if i < short {
			block = append(block, 0)
		}
		all = append(all, append(block, ecc...))
	}
	var result []byte
	for i := range all[0] {
		for j, block := range all {
			if i != shortLen-eccLen || j >= short {
				result = append(result, block[i])
			}
		}
	}
	return result
}

func (q *code) drawCodewords(data []byte) {
	i := 0
	for right := q.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < q.size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = q.size - 1 - vert
				}
				if !q.function[y*q.size+x] && i < len(data)*8 {
					q.modules[y*q.size+x] = bit(int(data[i>>3]), 7-i&7)
					i++
				}
			}
		}
	}
}

func (q *code) applyMask(mask int) {
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; x++ {
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (x/3+y/2)%2 == 0
			case 5:
				invert = x*y%2+x*y%3 == 0
			case 6:
				invert = (x*y%2+x*y%3)%2 == 0
			case 7:
				invert = ((x+y)%2+x*y%3)%2 == 0
			}
			if invert && !q.function[y*q.size+x] {
				q.modules[y*q.size+x] = !q.modules[y*q.size+x]
			}
		}
	}
}

// finderPenalty is the run history N3 counts finder-like patterns in.
type finderPenalty struct {
	size    int
	history [7]int
}

func (f *finderPenalty) count() int {
	h := f.history
	n := h[1]
	core := n > 0 && h[2] == n && h[3] == n*3 && h[4] == n && h[5] == n
	c := 0
	if core && h[0] >= n*4 && h[6] >= n {
		c++
	}
	if core && h[6] >= n*4 && h[0] >= n {
		c++
	}
	return c
}

func (f *finderPenalty) add(run int) {
	if f.history[0] == 0 {
		run += f.size
	}
	copy(f.history[1:], f.history[:6])
	f.history[0] = run
}

func (f *finderPenalty) terminate(color bool, run int) int {
	if color {
		f.add(run)
		run = 0
	}
	f.add(run + f.size)
	return f.count()
}

func (q *code) penalty() int {
	result := 0
	line := func(get func(i int) bool) {
		color, run := false, 0
		history := finderPenalty{size: q.size}
		for i := 0; i < q.size; i++ {
			if get(i) == color {
				run++
				if run == 5 {
					result += penaltyN1
				} else if run > 5 {
					result++
				}
			} else {
				history.add(run)
				if !color {
					result += history.count() * penaltyN3
				}
				color = get(i)
				run = 1
			}
		}
		result += history.terminate(color, run) * penaltyN3
	}
	for y := 0; y < q.size; y++ {
		line(func(x int) bool { return q.at(x, y) })
	}
	for x := 0; x < q.size; x++ {
		line(func(y int) bool { return q.at(x, y) })
	}
	for y := 0; y < q.size-1; y++ {
		for x := 0; x < q.size-1; x++ {
			c := q.at(x, y)
			if c == q.at(x+1, y) && c == q.at(x, y+1) && c == q.at(x+1, y+1) {
				result += penaltyN2
			}
		}
	}
	dark := 0
	for _, m := range q.modules {
		if m {
			dark++
		}
	}
	total := q.size * q.size
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return result + k*penaltyN4
}

// Text draws rows for a terminal: two module rows per line in half blocks,
// with a four-module quiet zone; color draws it black on white so it scans
// whatever the terminal's colours (else plain characters, dark drawn).
func Text(rows []string, color bool) string {
	const quiet = 4
	size := len(rows)
	dark := func(x, y int) bool {
		return x >= 0 && x < size && y >= 0 && y < size && x < len(rows[y]) && rows[y][x] == '1'
	}
	var lines []string
	for y := -quiet; y < size+quiet; y += 2 {
		var line strings.Builder
		for x := -quiet; x < size+quiet; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				line.WriteRune('█')
			case top:
				line.WriteRune('▀')
			case bottom:
				line.WriteRune('▄')
			default:
				line.WriteByte(' ')
			}
		}
		if color {
			lines = append(lines, "\x1b[30;47m"+line.String()+"\x1b[0m")
		} else {
			lines = append(lines, line.String())
		}
	}
	return strings.Join(lines, "\n")
}
