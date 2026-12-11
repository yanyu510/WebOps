package crypto

import (
	"fmt"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M, Versions 1..10).
// Zero external dependencies; renders crisp offline SVG for TOTP otpauth:// URIs.

type qrVersionSpec struct {
	version    int
	size       int
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
	alignPos   []int
}

// ISO/IEC 18004 Level M specifications for Versions 1..10 (up to 213 UTF-8 bytes).
var qrSpecsM = []qrVersionSpec{
	{version: 1, size: 21, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, alignPos: nil},
	{version: 2, size: 25, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, alignPos: []int{6, 18}},
	{version: 3, size: 29, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, alignPos: []int{6, 22}},
	{version: 4, size: 33, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, alignPos: []int{6, 26}},
	{version: 5, size: 37, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, alignPos: []int{6, 30}},
	{version: 6, size: 41, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, alignPos: []int{6, 34}},
	{version: 7, size: 45, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, alignPos: []int{6, 22, 38}},
	{version: 8, size: 49, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, alignPos: []int{6, 24, 42}},
	{version: 9, size: 53, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, alignPos: []int{6, 26, 46}},
	{version: 10, size: 57, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, alignPos: []int{6, 28, 50}},
}

func (s qrVersionSpec) totalDataBytes() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

func (s qrVersionSpec) charCountBits() int {
	if s.version >= 10 {
		return 16
	}
	return 8
}

// EncodeQRMatrix encodes UTF-8 text into a boolean QR matrix (true = dark module) at ECC level M.
func EncodeQRMatrix(text string) ([][]bool, error) {
	payload := []byte(text)
	var spec *qrVersionSpec
	for i := range qrSpecsM {
		s := &qrSpecsM[i]
		// 4 bits mode (0100) + charCountBits + payload*8
		needBits := 4 + s.charCountBits() + len(payload)*8
		if needBits <= s.totalDataBytes()*8 {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("qr payload too long (%d bytes)", len(payload))
	}

	// Build bit stream
	dataCodewords := buildDataCodewords(payload, *spec)
	finalBytes := interleaveWithECC(dataCodewords, *spec)

	// Build base matrix with function patterns
	size := spec.size
	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for y := 0; y < size; y++ {
		modules[y] = make([]bool, size)
		isFunc[y] = make([]bool, size)
	}

	drawFunctionPatterns(modules, isFunc, *spec)
	placeDataBits(modules, isFunc, finalBytes, size)

	// Evaluate all 8 masks and choose lowest penalty
	bestMask := 0
	bestPenalty := 1 << 30
	var bestMatrix [][]bool
	for mask := 0; mask < 8; mask++ {
		cand := cloneMatrix(modules)
		applyMask(cand, isFunc, mask)
		drawFormatBits(cand, mask)
		if spec.version >= 7 {
			drawVersionBits(cand, spec.version)
		}
		p := computePenalty(cand)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestMatrix = cand
		}
	}
	_ = bestMask
	return bestMatrix, nil
}

// RenderQRSVG renders text as a standalone, crisp SVG QR code with 4-module quiet zone.
func RenderQRSVG(text string) (string, error) {
	matrix, err := EncodeQRMatrix(text)
	if err != nil {
		return "", err
	}
	const quiet = 4
	n := len(matrix)
	vb := n + quiet*2
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, vb, vb)
	b.WriteString(`<rect width="100%" height="100%" fill="#ffffff"/>`)
	b.WriteString(`<path fill="#0f172a" d="`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if matrix[y][x] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

type bitBuffer struct {
	bits []bool
}

func (bb *bitBuffer) appendBits(val uint32, length int) {
	for i := length - 1; i >= 0; i-- {
		bb.bits = append(bb.bits, ((val>>uint(i))&1) != 0)
	}
}

func buildDataCodewords(payload []byte, spec qrVersionSpec) []byte {
	var bb bitBuffer
	// Byte mode indicator = 0100
	bb.appendBits(0b0100, 4)
	bb.appendBits(uint32(len(payload)), spec.charCountBits())
	for _, b := range payload {
		bb.appendBits(uint32(b), 8)
	}

	capacityBits := spec.totalDataBytes() * 8
	// Terminator up to 4 zero bits
	term := capacityBits - len(bb.bits)
	if term > 4 {
		term = 4
	}
	if term > 0 {
		bb.appendBits(0, term)
	}
	// Pad to byte boundary
	for len(bb.bits)%8 != 0 {
		bb.bits = append(bb.bits, false)
	}

	out := make([]byte, 0, spec.totalDataBytes())
	for i := 0; i < len(bb.bits); i += 8 {
		var v byte
		for j := 0; j < 8; j++ {
			v <<= 1
			if bb.bits[i+j] {
				v |= 1
			}
		}
		out = append(out, v)
	}
	// Pad alternating 0xEC, 0x11
	padToggle := true
	for len(out) < spec.totalDataBytes() {
		if padToggle {
			out = append(out, 0xEC)
		} else {
			out = append(out, 0x11)
		}
		padToggle = !padToggle
	}
	return out
}

func interleaveWithECC(data []byte, spec qrVersionSpec) []byte {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, totalBlocks)
	eccBlocks := make([][]byte, 0, totalBlocks)
	gen := rsGeneratorPoly(spec.ecPerBlock)

	offset := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := data[offset : offset+spec.g1Data]
		offset += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsRemainder(blk, gen))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := data[offset : offset+spec.g2Data]
		offset += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		eccBlocks = append(eccBlocks, rsRemainder(blk, gen))
	}

	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}

	out := make([]byte, 0, len(data)+totalBlocks*spec.ecPerBlock)
	for col := 0; col < maxDataLen; col++ {
		for _, blk := range dataBlocks {
			if col < len(blk) {
				out = append(out, blk[col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for _, ecc := range eccBlocks {
			out = append(out, ecc[col])
		}
	}
	return out
}

// GF(256) multiplication modulo 0x11D (x^8 + x^4 + x^3 + x^2 + 1)
func gfMul(a, b byte) byte {
	var res byte
	for i := 0; i < 8; i++ {
		if (b & 1) != 0 {
			res ^= a
		}
		hi := (a & 0x80) != 0
		a <<= 1
		if hi {
			a ^= 0x1D
		}
		b >>= 1
	}
	return res
}

func rsGeneratorPoly(degree int) []byte {
	poly := make([]byte, degree)
	poly[degree-1] = 1
	var root byte = 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			poly[j] = gfMul(poly[j], root)
			if j+1 < degree {
				poly[j] ^= poly[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return poly
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for j := 0; j < len(gen); j++ {
			rem[j] ^= gfMul(gen[j], factor)
		}
	}
	return rem
}

func drawFunctionPatterns(m, f [][]bool, spec qrVersionSpec) {
	size := spec.size
	setFunc := func(x, y int, dark bool) {
		if x >= 0 && x < size && y >= 0 && y < size {
			m[y][x] = dark
			f[y][x] = true
		}
	}

	// Timing patterns
	for i := 0; i < size; i++ {
		setFunc(6, i, i%2 == 0)
		setFunc(i, 6, i%2 == 0)
	}

	// Finder patterns + separators (top-left, top-right, bottom-left)
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := absInt(dx)
				if absInt(dy) > dist {
					dist = absInt(dy)
				}
				dark := dist != 2 && dist != 4
				setFunc(cx+dx, cy+dy, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)

	// Alignment patterns
	pos := spec.alignPos
	for i, cy := range pos {
		for j, cx := range pos {
			// Skip positions overlapping the 3 finder patterns
			if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := absInt(dx)
					if absInt(dy) > dist {
						dist = absInt(dy)
					}
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format info areas + fixed dark module
	for i := 0; i <= 5; i++ {
		setFunc(8, i, false)
	}
	setFunc(8, 7, false)
	setFunc(8, 8, false)
	setFunc(7, 8, false)
	for i := 0; i <= 5; i++ {
		setFunc(i, 8, false)
	}
	for i := 0; i < 8; i++ {
		setFunc(size-1-i, 8, false)
	}
	for i := 0; i < 7; i++ {
		setFunc(8, size-7+i, false)
	}
	setFunc(8, size-8, true) // Dark module

	// Reserve version info areas for version >= 7
	if spec.version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				setFunc(size-11+j, i, false)
				setFunc(i, size-11+j, false)
			}
		}
	}
}

func placeDataBits(m, f [][]bool, codewords []byte, size int) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5 // Skip vertical timing column
		}
		for step := 0; step < size; step++ {
			y := step
			if upward {
				y = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				x := right - dx
				if !f[y][x] {
					dark := false
					if bitIdx < totalBits {
						dark = ((codewords[bitIdx>>3] >> uint(7-(bitIdx&7))) & 1) != 0
					}
					m[y][x] = dark
					bitIdx++
				}
			}
		}
		upward = !upward
	}
}

func applyMask(m, f [][]bool, mask int) {
	size := len(m)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if f[y][x] {
				continue
			}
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
				invert = (y/2+x/3)%2 == 0
			case 5:
				invert = (x*y)%2+(x*y)%3 == 0
			case 6:
				invert = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				invert = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if invert {
				m[y][x] = !m[y][x]
			}
		}
	}
}

// Level M format indicator is 00 (binary). Compute 15-bit BCH(15,5) format bits and XOR with 0x5412.
func drawFormatBits(m [][]bool, mask int) {
	// Format data: 2-bit EC level (M = 00) + 3-bit mask
	data := (0b00 << 3) | (mask & 0x7)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	size := len(m)
	// First copy around top-left finder
	for i := 0; i <= 5; i++ {
		m[i][8] = ((bits >> uint(i)) & 1) != 0
	}
	m[7][8] = ((bits >> 6) & 1) != 0
	m[8][8] = ((bits >> 7) & 1) != 0
	m[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		m[8][14-i] = ((bits >> uint(i)) & 1) != 0
	}
	// Second copy around top-right and bottom-left finders
	for i := 0; i < 8; i++ {
		m[8][size-1-i] = ((bits >> uint(i)) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		m[size-15+i][8] = ((bits >> uint(i)) & 1) != 0
	}
	m[size-8][8] = true
}

// Compute 18-bit BCH(18,6) version info for versions >= 7.
func drawVersionBits(m [][]bool, version int) {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := (version << 12) | rem

	size := len(m)
	for i := 0; i < 18; i++ {
		dark := ((bits >> uint(i)) & 1) != 0
		a := size - 11 + i%3
		b := i / 3
		m[b][a] = dark
		m[a][b] = dark
	}
}

func computePenalty(m [][]bool) int {
	n := len(m)
	penalty := 0

	// Rule 1: adjacent modules in row/column with same color
	for y := 0; y < n; y++ {
		runColor := m[y][0]
		runLen := 1
		for x := 1; x < n; x++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[y][x]
				runLen = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		runColor := m[0][x]
		runLen := 1
		for y := 1; y < n; y++ {
			if m[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[y][x]
				runLen = 1
			}
		}
	}

	// Rule 2: 2x2 blocks of same color
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := m[y][x]
			if m[y][x+1] == c && m[y+1][x] == c && m[y+1][x+1] == c {
				penalty += 3
			}
		}
	}

	// Rule 3: finder-like pattern 10111010000 or 00001011101
	hasFinderLike := func(seq []bool) bool {
		// 10111010000
		p1 := seq[0] && !seq[1] && seq[2] && seq[3] && seq[4] && !seq[5] && seq[6] && !seq[7] && !seq[8] && !seq[9] && !seq[10]
		// 00001011101
		p2 := !seq[0] && !seq[1] && !seq[2] && !seq[3] && seq[4] && !seq[5] && seq[6] && seq[7] && seq[8] && !seq[9] && seq[10]
		return p1 || p2
	}
	buf := make([]bool, 11)
	for y := 0; y < n; y++ {
		for x := 0; x <= n-11; x++ {
			copy(buf, m[y][x:x+11])
			if hasFinderLike(buf) {
				penalty += 40
			}
		}
	}
	for x := 0; x < n; x++ {
		for y := 0; y <= n-11; y++ {
			for k := 0; k < 11; k++ {
				buf[k] = m[y+k][x]
			}
			if hasFinderLike(buf) {
				penalty += 40
			}
		}
	}

	// Rule 4: dark ratio balance
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if m[y][x] {
				dark++
			}
		}
	}
	total := n * n
	k := absInt(dark*20-total*10) / total
	penalty += k * 10
	return penalty
}

func cloneMatrix(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = make([]bool, len(src[i]))
		copy(dst[i], src[i])
	}
	return dst
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
