package netdebug

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	pcapMagicLE     = 0xa1b2c3d4
	pcapMagicBE     = 0xd4c3b2a1
	pcapMagicNanoLE = 0xa1b23c4d
	pcapMagicNanoBE = 0x4d3cb2a1
	pcapngSHBType   = 0x0A0D0D0A
	pcapngBOM       = 0x1A2B3C4D

	// Standard libpcap Link-Layer Header Types (DLT_*)
	LinkTypeNull      uint32 = 0
	LinkTypeEthernet  uint32 = 1
	LinkTypeRawIP     uint32 = 101
	LinkTypeRawIPAlt  uint32 = 12
	LinkTypeLinuxSLL  uint32 = 113
	LinkTypeLinuxSLL2 uint32 = 276
)

// RawPacket is a single frame read from a PCAP or PCAPNG stream.
type RawPacket struct {
	Timestamp   time.Time
	CapturedLen uint32
	OriginalLen uint32
	LinkType    uint32
	Data        []byte
}

// PacketReader reads packets sequentially from either classic PCAP or PCAPNG streams.
type PacketReader struct {
	r          *bufio.Reader
	format     string // "pcap" | "pcapng"
	order      binary.ByteOrder
	nano       bool
	linkType   uint32
	snaplen    uint32
	ifaces     []pcapngInterface
	packetDone bool
}

type pcapngInterface struct {
	linkType uint32
	tsResol  float64 // seconds per unit (default 1e-6)
}

// NewPacketReader auto-detects PCAP (LE/BE, usec/nsec) or PCAPNG from the input stream.
func NewPacketReader(in io.Reader) (*PacketReader, error) {
	br := bufio.NewReaderSize(in, 64*1024)
	magicBytes, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	le := binary.LittleEndian.Uint32(magicBytes)
	switch le {
	case pcapMagicLE:
		return initClassicPCAP(br, binary.LittleEndian, false)
	case pcapMagicBE:
		return initClassicPCAP(br, binary.BigEndian, false)
	case pcapMagicNanoLE:
		return initClassicPCAP(br, binary.LittleEndian, true)
	case pcapMagicNanoBE:
		return initClassicPCAP(br, binary.BigEndian, true)
	case pcapngSHBType:
		return initPCAPNG(br)
	default:
		return nil, fmt.Errorf("unrecognized capture file header: 0x%08x (expected .pcap or .pcapng)", le)
	}
}

func initClassicPCAP(br *bufio.Reader, order binary.ByteOrder, nano bool) (*PacketReader, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}
	snaplen := order.Uint32(hdr[16:20])
	linkType := order.Uint32(hdr[20:24])
	return &PacketReader{
		r:        br,
		format:   "pcap",
		order:    order,
		nano:     nano,
		linkType: linkType,
		snaplen:  snaplen,
	}, nil
}

func initPCAPNG(br *bufio.Reader) (*PacketReader, error) {
	pr := &PacketReader{
		r:      br,
		format: "pcapng",
		order:  binary.LittleEndian,
	}
	// Read initial SHB to establish byte order
	blockType, body, err := pr.readNextNGBlock(true)
	if err != nil {
		return nil, fmt.Errorf("read pcapng SHB: %w", err)
	}
	if blockType != pcapngSHBType {
		return nil, fmt.Errorf("expected pcapng SHB, got 0x%08x", blockType)
	}
	_ = body
	return pr, nil
}

func (p *PacketReader) Format() string {
	return p.format
}

func (p *PacketReader) LinkType() uint32 {
	if p.format == "pcapng" && len(p.ifaces) > 0 {
		return p.ifaces[0].linkType
	}
	return p.linkType
}

func (p *PacketReader) Snaplen() uint32 {
	if p.snaplen == 0 {
		return 65535
	}
	return p.snaplen
}

// Next reads the next packet from the capture stream, returning io.EOF when exhausted.
func (p *PacketReader) Next() (*RawPacket, error) {
	if p.format == "pcap" {
		return p.nextClassic()
	}
	return p.nextPCAPNG()
}

func (p *PacketReader) nextClassic() (*RawPacket, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	tsSec := p.order.Uint32(hdr[0:4])
	tsSub := p.order.Uint32(hdr[4:8])
	inclLen := p.order.Uint32(hdr[8:12])
	origLen := p.order.Uint32(hdr[12:16])

	if inclLen > 16*1024*1024 {
		return nil, fmt.Errorf("invalid pcap packet length: %d", inclLen)
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(p.r, data); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	var ns int64
	if p.nano {
		ns = int64(tsSub)
	} else {
		ns = int64(tsSub) * 1000
	}
	return &RawPacket{
		Timestamp:   time.Unix(int64(tsSec), ns).UTC(),
		CapturedLen: inclLen,
		OriginalLen: origLen,
		LinkType:    p.linkType,
		Data:        data,
	}, nil
}

func (p *PacketReader) readNextNGBlock(isSHB bool) (uint32, []byte, error) {
	var pre [8]byte
	if _, err := io.ReadFull(p.r, pre[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, io.EOF
		}
		return 0, nil, err
	}

	var blockType, blockLen uint32
	if isSHB || binary.LittleEndian.Uint32(pre[0:4]) == pcapngSHBType {
		// Peek BOM (first 4 bytes of SHB body) to determine byte order
		bomBytes, err := p.r.Peek(4)
		if err != nil {
			return 0, nil, io.EOF
		}
		if binary.LittleEndian.Uint32(bomBytes) == pcapngBOM {
			p.order = binary.LittleEndian
		} else if binary.BigEndian.Uint32(bomBytes) == pcapngBOM {
			p.order = binary.BigEndian
		}
		blockType = pcapngSHBType
		blockLen = p.order.Uint32(pre[4:8])
		// Reset interface list on new section
		p.ifaces = nil
	} else {
		blockType = p.order.Uint32(pre[0:4])
		blockLen = p.order.Uint32(pre[4:8])
	}

	if blockLen < 12 || blockLen > 32*1024*1024 {
		return 0, nil, fmt.Errorf("invalid pcapng block length: %d", blockLen)
	}
	remLen := int(blockLen) - 8
	rem := make([]byte, remLen)
	if _, err := io.ReadFull(p.r, rem); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, io.EOF
		}
		return 0, nil, err
	}
	// Strip trailing 4-byte block total length
	return blockType, rem[:len(rem)-4], nil
}

func (p *PacketReader) nextPCAPNG() (*RawPacket, error) {
	for {
		blockType, body, err := p.readNextNGBlock(false)
		if err != nil {
			return nil, err
		}
		switch blockType {
		case pcapngSHBType:
			continue
		case 0x00000001: // Interface Description Block (IDB)
			if len(body) >= 8 {
				lt := uint32(p.order.Uint16(body[0:2]))
				snap := p.order.Uint32(body[4:8])
				if p.snaplen == 0 && snap > 0 {
					p.snaplen = snap
				}
				tsResol := 1e-6
				// Parse IDB options for if_tsresol (code 9)
				opts := body[8:]
				for len(opts) >= 4 {
					code := p.order.Uint16(opts[0:2])
					optLen := int(p.order.Uint16(opts[2:4]))
					opts = opts[4:]
					if code == 0 || optLen > len(opts) {
						break
					}
					if code == 9 && optLen >= 1 {
						val := opts[0]
						if val&0x80 == 0 {
							// power of 10
							r := 1.0
							for i := 0; i < int(val); i++ {
								r /= 10.0
							}
							tsResol = r
						} else {
							// power of 2
							shift := val & 0x7f
							r := 1.0
							for i := 0; i < int(shift); i++ {
								r /= 2.0
							}
							tsResol = r
						}
					}
					padded := (optLen + 3) & ^3
					if padded > len(opts) {
						break
					}
					opts = opts[padded:]
				}
				p.ifaces = append(p.ifaces, pcapngInterface{linkType: lt, tsResol: tsResol})
				if len(p.ifaces) == 1 {
					p.linkType = lt
				}
			}
		case 0x00000006: // Enhanced Packet Block (EPB)
			if len(body) < 20 {
				continue
			}
			ifaceID := int(p.order.Uint32(body[0:4]))
			tsHigh := uint64(p.order.Uint32(body[4:8]))
			tsLow := uint64(p.order.Uint32(body[8:12]))
			capLen := p.order.Uint32(body[12:16])
			origLen := p.order.Uint32(body[16:20])
			if int(20+capLen) > len(body) {
				continue
			}
			data := make([]byte, capLen)
			copy(data, body[20:20+capLen])

			lt := p.linkType
			tsResol := 1e-6
			if ifaceID >= 0 && ifaceID < len(p.ifaces) {
				lt = p.ifaces[ifaceID].linkType
				tsResol = p.ifaces[ifaceID].tsResol
			}
			rawTS := (tsHigh << 32) | tsLow
			secFloat := float64(rawTS) * tsResol
			sec := int64(secFloat)
			nsec := int64((secFloat - float64(sec)) * 1e9)
			return &RawPacket{
				Timestamp:   time.Unix(sec, nsec).UTC(),
				CapturedLen: capLen,
				OriginalLen: origLen,
				LinkType:    lt,
				Data:        data,
			}, nil
		case 0x00000003: // Simple Packet Block (SPB)
			if len(body) < 4 {
				continue
			}
			origLen := p.order.Uint32(body[0:4])
			data := make([]byte, len(body)-4)
			copy(data, body[4:])
			lt := p.linkType
			if len(p.ifaces) > 0 {
				lt = p.ifaces[0].linkType
			}
			return &RawPacket{
				Timestamp:   time.Now().UTC(),
				CapturedLen: uint32(len(data)),
				OriginalLen: origLen,
				LinkType:    lt,
				Data:        data,
			}, nil
		default:
			continue
		}
	}
}

// PCAPWriter writes 100% standard Wireshark-compatible libpcap (.pcap) files.
type PCAPWriter struct {
	w          io.Writer
	linkType   uint32
	snaplen    uint32
	wroteHdr   bool
}

func NewPCAPWriter(w io.Writer, snaplen uint32, linkType uint32) *PCAPWriter {
	if snaplen == 0 {
		snaplen = 65535
	}
	return &PCAPWriter{
		w:        w,
		snaplen:  snaplen,
		linkType: linkType,
	}
}

func (pw *PCAPWriter) WriteHeader() error {
	if pw.wroteHdr {
		return nil
	}
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicLE)
	binary.LittleEndian.PutUint16(hdr[4:6], 2) // major
	binary.LittleEndian.PutUint16(hdr[6:8], 4) // minor
	binary.LittleEndian.PutUint32(hdr[8:12], 0)
	binary.LittleEndian.PutUint32(hdr[12:16], 0)
	binary.LittleEndian.PutUint32(hdr[16:20], pw.snaplen)
	binary.LittleEndian.PutUint32(hdr[20:24], pw.linkType)
	if _, err := pw.w.Write(hdr[:]); err != nil {
		return err
	}
	pw.wroteHdr = true
	return nil
}

func (pw *PCAPWriter) WritePacket(ts time.Time, data []byte, origLen uint32) error {
	if !pw.wroteHdr {
		if err := pw.WriteHeader(); err != nil {
			return err
		}
	}
	if origLen == 0 {
		origLen = uint32(len(data))
	}
	var ph [16]byte
	binary.LittleEndian.PutUint32(ph[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(ph[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(ph[12:16], origLen)
	if _, err := pw.w.Write(ph[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(data)
	return err
}
