package crypto

import (
	"encoding/binary"
	"fmt"
	"math"
)

// Minimal, strict RFC 8949 CBOR decoder covering the exact subset used by WebAuthn
// attestationObject and COSE_Key structures (unsigned/negative ints, byte/text strings,
// arrays, maps, bools, null). Zero external dependencies.

type cborDecoder struct {
	data  []byte
	pos   int
	depth int
}

const maxCBORDepth = 16

func decodeCBOR(data []byte) (any, int, error) {
	d := &cborDecoder{data: data}
	val, err := d.readValue()
	if err != nil {
		return nil, 0, err
	}
	return val, d.pos, nil
}

func (d *cborDecoder) readByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, fmt.Errorf("cbor: unexpected EOF")
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *cborDecoder) readBytes(n int) ([]byte, error) {
	if n < 0 || d.pos+n > len(d.data) {
		return nil, fmt.Errorf("cbor: unexpected EOF reading %d bytes", n)
	}
	out := make([]byte, n)
	copy(out, d.data[d.pos:d.pos+n])
	d.pos += n
	return out, nil
}

func (d *cborDecoder) readUintArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := d.readByte()
		return uint64(b), err
	case ai == 25:
		b, err := d.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(b)), nil
	case ai == 26:
		b, err := d.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(b)), nil
	case ai == 27:
		b, err := d.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	default:
		return 0, fmt.Errorf("cbor: unsupported additional info %d", ai)
	}
}

func (d *cborDecoder) readValue() (any, error) {
	if d.depth > maxCBORDepth {
		return nil, fmt.Errorf("cbor: max nesting depth exceeded")
	}
	head, err := d.readByte()
	if err != nil {
		return nil, err
	}
	major := head >> 5
	ai := head & 0x1f

	switch major {
	case 0: // Unsigned integer
		u, err := d.readUintArg(ai)
		if err != nil {
			return nil, err
		}
		if u > math.MaxInt64 {
			return u, nil
		}
		return int64(u), nil
	case 1: // Negative integer (-1 - n)
		u, err := d.readUintArg(ai)
		if err != nil {
			return nil, err
		}
		if u > math.MaxInt64 {
			return nil, fmt.Errorf("cbor: negative int overflow")
		}
		return -1 - int64(u), nil
	case 2: // Byte string
		if ai == 31 {
			return nil, fmt.Errorf("cbor: indefinite byte string not supported")
		}
		n, err := d.readUintArg(ai)
		if err != nil || n > 1<<20 {
			return nil, fmt.Errorf("cbor: invalid byte string length")
		}
		return d.readBytes(int(n))
	case 3: // Text string
		if ai == 31 {
			return nil, fmt.Errorf("cbor: indefinite text string not supported")
		}
		n, err := d.readUintArg(ai)
		if err != nil || n > 1<<20 {
			return nil, fmt.Errorf("cbor: invalid text string length")
		}
		b, err := d.readBytes(int(n))
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4: // Array
		if ai == 31 {
			return nil, fmt.Errorf("cbor: indefinite array not supported")
		}
		n, err := d.readUintArg(ai)
		if err != nil || n > 4096 {
			return nil, fmt.Errorf("cbor: invalid array length")
		}
		d.depth++
		defer func() { d.depth-- }()
		arr := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			v, err := d.readValue()
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 5: // Map
		if ai == 31 {
			return nil, fmt.Errorf("cbor: indefinite map not supported")
		}
		n, err := d.readUintArg(ai)
		if err != nil || n > 4096 {
			return nil, fmt.Errorf("cbor: invalid map length")
		}
		d.depth++
		defer func() { d.depth-- }()
		m := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			k, err := d.readValue()
			if err != nil {
				return nil, err
			}
			v, err := d.readValue()
			if err != nil {
				return nil, err
			}
			// Guard against unhashable keys (e.g. slices/maps)
			switch k.(type) {
			case string, int64, uint64, bool:
				m[k] = v
			default:
				return nil, fmt.Errorf("cbor: unsupported map key type %T", k)
			}
		}
		return m, nil
	case 6: // Semantic tag: read tag number then wrapped item
		if _, err := d.readUintArg(ai); err != nil {
			return nil, err
		}
		d.depth++
		defer func() { d.depth-- }()
		return d.readValue()
	case 7: // Simple values & floats
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		case 24:
			b, err := d.readByte()
			return b, err
		case 25:
			_, err := d.readBytes(2)
			return nil, err
		case 26:
			_, err := d.readBytes(4)
			return nil, err
		case 27:
			_, err := d.readBytes(8)
			return nil, err
		default:
			return nil, fmt.Errorf("cbor: unsupported simple value %d", ai)
		}
	default:
		return nil, fmt.Errorf("cbor: unsupported major type %d", major)
	}
}
