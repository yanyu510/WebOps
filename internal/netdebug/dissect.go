package netdebug

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type recentAnyTCP struct {
	ts          time.Time
	ifIndex     uint32
	pktType     uint8
	ipID        uint16
	seq         uint32
	endSeq      uint32
	ack         uint32
	flags       uint8
	payloadLen  int
	tcpChecksum uint16
}

type recentAnyOther struct {
	ts       time.Time
	ifIndex  uint32
	pktType  uint8
	ipID     uint16
	proto    string
	srcPort  int
	dstPort  int
	wireLen  int
}

// Dissector decodes raw packets into Wireshark-style structured layers and tracks TCP streams & anomalies.
type Dissector struct {
	firstTS        time.Time
	seqNum         int
	streamIDs      map[string]int
	nextStream     int
	tcpTrackers    map[string]*tcpDirTracker
	synTimes       map[string]time.Time // clientKey -> SYN timestamp
	handshakes     []float64            // handshake RTTs in ms
	anyRecentTCP   map[string][]recentAnyTCP
	anyRecentOther map[string][]recentAnyOther
}

const maxTrackedSeqsPerFlow = 4096

type tcpDirTracker struct {
	maxEndSeq uint32
	seenAny   bool
	seenSeqs  map[uint32]bool
	seqRing   []uint32
	ringPos   int
}

func (tr *tcpDirTracker) recordSeq(seq uint32) {
	if tr.seenSeqs[seq] {
		return
	}
	if len(tr.seqRing) < maxTrackedSeqsPerFlow {
		tr.seqRing = append(tr.seqRing, seq)
		tr.seenSeqs[seq] = true
		return
	}
	// Sliding-window eviction so long streams (>4096 segments) keep detecting retransmissions accurately
	old := tr.seqRing[tr.ringPos]
	delete(tr.seenSeqs, old)
	tr.seqRing[tr.ringPos] = seq
	tr.ringPos = (tr.ringPos + 1) % maxTrackedSeqsPerFlow
	tr.seenSeqs[seq] = true
}

func NewDissector() *Dissector {
	return &Dissector{
		streamIDs:      make(map[string]int),
		tcpTrackers:    make(map[string]*tcpDirTracker),
		synTimes:       make(map[string]time.Time),
		anyRecentTCP:   make(map[string][]recentAnyTCP),
		anyRecentOther: make(map[string][]recentAnyOther),
	}
}

func (d *Dissector) HandshakeRTTs() []float64 {
	return d.handshakes
}

// Dissect parses a single raw packet. If includeDetail is true, layers & hex are populated.
func (d *Dissector) Dissect(raw *RawPacket, includeDetail bool) *DecodedPacket {
	d.seqNum++
	if d.firstTS.IsZero() {
		d.firstTS = raw.Timestamp
	}
	relSec := raw.Timestamp.Sub(d.firstTS).Seconds()
	if relSec < 0 {
		relSec = 0
	}

	pkt := &DecodedPacket{
		Number:      d.seqNum,
		Timestamp:   raw.Timestamp,
		RelativeSec: relSec,
		CapturedLen: int(raw.CapturedLen),
		OriginalLen: int(raw.OriginalLen),
		LinkType:    raw.LinkType,
		Protocol:    "UNKNOWN",
		StreamID:    -1,
		Severity:    "normal",
		RawBytes:    raw.Data,
	}
	if includeDetail {
		pkt.RawHex = hex.EncodeToString(raw.Data)
	}

	data := raw.Data
	frameLayer := PacketLayer{
		Name:    "Frame",
		Summary: fmt.Sprintf("Frame %d: %d bytes on wire, %d bytes captured", pkt.Number, raw.OriginalLen, raw.CapturedLen),
		Offset:  0,
		Length:  len(data),
		Fields: []PacketField{
			{Name: "Frame Number", Value: fmt.Sprintf("%d", pkt.Number), Offset: 0, Length: len(data)},
			{Name: "Arrival Time", Value: raw.Timestamp.UTC().Format(time.RFC3339Nano), Offset: 0, Length: len(data)},
			{Name: "Captured Length", Value: fmt.Sprintf("%d bytes", raw.CapturedLen), Offset: 0, Length: len(data)},
			{Name: "Wire Length", Value: fmt.Sprintf("%d bytes", raw.OriginalLen), Offset: 0, Length: len(data)},
			{Name: "Link Layer Type", Value: linkTypeName(raw.LinkType), Offset: 0, Length: 0},
		},
	}
	if includeDetail {
		pkt.Layers = append(pkt.Layers, frameLayer)
	}

	etherType, l3Off, l2Layer, lmeta, ok := parseLinkLayer(raw.LinkType, data)
	if !ok {
		pkt.Info = fmt.Sprintf("Truncated frame (%d bytes)", len(data))
		return pkt
	}
	pkt.linkIfIndex = lmeta.ifIndex
	pkt.linkPktType = lmeta.pktType
	pkt.hasLinkMeta = lmeta.isAny
	if includeDetail && l2Layer != nil {
		pkt.Layers = append(pkt.Layers, *l2Layer)
	}

	// Unwrap 802.1Q / QinQ VLAN tags
	for (etherType == 0x8100 || etherType == 0x88a8) && l3Off+4 <= len(data) {
		tci := binary.BigEndian.Uint16(data[l3Off : l3Off+2])
		vlanID := tci & 0x0fff
		pcp := (tci >> 13) & 0x07
		nextType := binary.BigEndian.Uint16(data[l3Off+2 : l3Off+4])
		if includeDetail {
			pkt.Layers = append(pkt.Layers, PacketLayer{
				Name:    "802.1Q Virtual LAN",
				Summary: fmt.Sprintf("VLAN ID: %d, Priority: %d", vlanID, pcp),
				Offset:  l3Off,
				Length:  4,
				Fields: []PacketField{
					{Name: "VLAN ID", Value: fmt.Sprintf("%d", vlanID), Offset: l3Off, Length: 2},
					{Name: "Priority (PCP)", Value: fmt.Sprintf("%d", pcp), Offset: l3Off, Length: 2},
					{Name: "Next EtherType", Value: fmt.Sprintf("0x%04x", nextType), Offset: l3Off + 2, Length: 2},
				},
			})
		}
		etherType = nextType
		l3Off += 4
	}

	switch etherType {
	case 0x0806: // ARP
		d.dissectARP(pkt, data, l3Off, includeDetail)
	case 0x0800: // IPv4
		d.dissectIPv4(pkt, data, l3Off, includeDetail)
	case 0x86dd: // IPv6
		d.dissectIPv6(pkt, data, l3Off, includeDetail)
	default:
		pkt.Protocol = fmt.Sprintf("0x%04x", etherType)
		pkt.Info = fmt.Sprintf("EtherType 0x%04x (%d bytes)", etherType, len(data)-l3Off)
	}

	return pkt
}

func linkTypeName(lt uint32) string {
	switch lt {
	case LinkTypeEthernet:
		return "Ethernet (1)"
	case LinkTypeLinuxSLL:
		return "Linux Cooked Capture SLL (113)"
	case LinkTypeLinuxSLL2:
		return "Linux Cooked Capture SLL2 (276)"
	case LinkTypeRawIP, LinkTypeRawIPAlt:
		return fmt.Sprintf("Raw IP (%d)", lt)
	case LinkTypeNull:
		return "BSD Loopback (0)"
	default:
		return fmt.Sprintf("DLT %d", lt)
	}
}

type parsedLinkMeta struct {
	ifIndex uint32
	pktType uint8
	isAny   bool
}

func parseLinkLayer(lt uint32, data []byte) (etherType uint16, nextOff int, layer *PacketLayer, meta parsedLinkMeta, ok bool) {
	switch lt {
	case LinkTypeEthernet:
		if len(data) < 14 {
			return 0, 0, nil, meta, false
		}
		dstMAC := net.HardwareAddr(data[0:6]).String()
		srcMAC := net.HardwareAddr(data[6:12]).String()
		et := binary.BigEndian.Uint16(data[12:14])
		l := &PacketLayer{
			Name:    "Ethernet II",
			Summary: fmt.Sprintf("Src: %s, Dst: %s", srcMAC, dstMAC),
			Offset:  0,
			Length:  14,
			Fields: []PacketField{
				{Name: "Destination MAC", Value: dstMAC, Offset: 0, Length: 6},
				{Name: "Source MAC", Value: srcMAC, Offset: 6, Length: 6},
				{Name: "Type", Value: fmt.Sprintf("0x%04x", et), Offset: 12, Length: 2},
			},
		}
		return et, 14, l, meta, true

	case LinkTypeLinuxSLL:
		if len(data) < 16 {
			return 0, 0, nil, meta, false
		}
		pktType := binary.BigEndian.Uint16(data[0:2])
		arphrd := binary.BigEndian.Uint16(data[2:4])
		addrLen := binary.BigEndian.Uint16(data[4:6])
		if addrLen > 8 {
			addrLen = 8
		}
		addrStr := hex.EncodeToString(data[6 : 6+addrLen])
		et := binary.BigEndian.Uint16(data[14:16])
		meta = parsedLinkMeta{pktType: uint8(pktType), isAny: true}
		l := &PacketLayer{
			Name:    "Linux Cooked Capture (SLL)",
			Summary: fmt.Sprintf("Packet Type: %d, Protocol: 0x%04x", pktType, et),
			Offset:  0,
			Length:  16,
			Fields: []PacketField{
				{Name: "Packet Type", Value: sllPacketTypeName(pktType), Offset: 0, Length: 2},
				{Name: "Link-layer Address Type", Value: fmt.Sprintf("%d", arphrd), Offset: 2, Length: 2},
				{Name: "Source Address", Value: addrStr, Offset: 6, Length: int(addrLen)},
				{Name: "Protocol", Value: fmt.Sprintf("0x%04x", et), Offset: 14, Length: 2},
			},
		}
		return et, 16, l, meta, true

	case LinkTypeLinuxSLL2:
		if len(data) < 20 {
			return 0, 0, nil, meta, false
		}
		et := binary.BigEndian.Uint16(data[0:2])
		ifIndex := binary.BigEndian.Uint32(data[4:8])
		pktType := data[10]
		addrLen := data[11]
		if addrLen > 8 {
			addrLen = 8
		}
		addrStr := hex.EncodeToString(data[12 : 12+addrLen])
		meta = parsedLinkMeta{ifIndex: ifIndex, pktType: pktType, isAny: true}
		l := &PacketLayer{
			Name:    "Linux Cooked Capture v2 (SLL2)",
			Summary: fmt.Sprintf("Interface Index: %d, Protocol: 0x%04x", ifIndex, et),
			Offset:  0,
			Length:  20,
			Fields: []PacketField{
				{Name: "Protocol", Value: fmt.Sprintf("0x%04x", et), Offset: 0, Length: 2},
				{Name: "Interface Index", Value: fmt.Sprintf("%d", ifIndex), Offset: 4, Length: 4},
				{Name: "Packet Type", Value: sllPacketTypeName(uint16(pktType)), Offset: 10, Length: 1},
				{Name: "Source Address", Value: addrStr, Offset: 12, Length: int(addrLen)},
			},
		}
		return et, 20, l, meta, true

	case LinkTypeRawIP, LinkTypeRawIPAlt:
		if len(data) < 1 {
			return 0, 0, nil, meta, false
		}
		ver := data[0] >> 4
		if ver == 4 {
			return 0x0800, 0, nil, meta, true
		}
		if ver == 6 {
			return 0x86dd, 0, nil, meta, true
		}
		return 0, 0, nil, meta, false

	case LinkTypeNull:
		if len(data) < 4 {
			return 0, 0, nil, meta, false
		}
		fam := binary.LittleEndian.Uint32(data[0:4])
		if fam == 2 {
			return 0x0800, 4, nil, meta, true
		}
		if fam == 10 || fam == 24 || fam == 28 || fam == 30 {
			return 0x86dd, 4, nil, meta, true
		}
		return 0, 4, nil, meta, false
	default:
		// Best-effort auto-detect IP header
		if len(data) >= 14 {
			et := binary.BigEndian.Uint16(data[12:14])
			if et == 0x0800 || et == 0x86dd || et == 0x0806 {
				return parseLinkLayer(LinkTypeEthernet, data)
			}
		}
		if len(data) >= 20 && (data[0]>>4 == 4) {
			return 0x0800, 0, nil, meta, true
		}
		return 0, 0, nil, meta, false
	}
}

func sllPacketTypeName(t uint16) string {
	switch t {
	case 0:
		return "Unicast to us (0)"
	case 1:
		return "Broadcast (1)"
	case 2:
		return "Multicast (2)"
	case 3:
		return "Other host (3)"
	case 4:
		return "Sent by us (4)"
	default:
		return fmt.Sprintf("%d", t)
	}
}

func (d *Dissector) dissectARP(pkt *DecodedPacket, data []byte, off int, detail bool) {
	pkt.Protocol = "ARP"
	pkt.Transport = "ARP"
	if off+28 > len(data) {
		pkt.Info = "Truncated ARP"
		return
	}
	op := binary.BigEndian.Uint16(data[off+6 : off+8])
	sha := net.HardwareAddr(data[off+8 : off+14]).String()
	spa := net.IP(data[off+14 : off+18]).String()
	tha := net.HardwareAddr(data[off+18 : off+24]).String()
	tpa := net.IP(data[off+24 : off+28]).String()
	pkt.SrcIP = spa
	pkt.DstIP = tpa
	opStr := fmt.Sprintf("Opcode %d", op)
	switch op {
	case 1:
		opStr = "Request (1)"
		pkt.Info = fmt.Sprintf("Who has %s? Tell %s", tpa, spa)
	case 2:
		opStr = "Reply (2)"
		pkt.Info = fmt.Sprintf("%s is at %s", spa, sha)
	default:
		pkt.Info = fmt.Sprintf("ARP %s %s -> %s", opStr, spa, tpa)
	}
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Address Resolution Protocol (ARP)",
			Summary: pkt.Info,
			Offset:  off,
			Length:  28,
			Fields: []PacketField{
				{Name: "Opcode", Value: opStr, Offset: off + 6, Length: 2},
				{Name: "Sender MAC", Value: sha, Offset: off + 8, Length: 6},
				{Name: "Sender IP", Value: spa, Offset: off + 14, Length: 4},
				{Name: "Target MAC", Value: tha, Offset: off + 18, Length: 6},
				{Name: "Target IP", Value: tpa, Offset: off + 24, Length: 4},
			},
		})
	}
}

func (d *Dissector) dissectIPv4(pkt *DecodedPacket, data []byte, off int, detail bool) {
	if off+20 > len(data) {
		pkt.Protocol = "IPv4"
		pkt.Info = "Truncated IPv4 header"
		return
	}
	ihl := int(data[off]&0x0f) * 4
	if ihl < 20 || off+ihl > len(data) {
		pkt.Protocol = "IPv4"
		pkt.Info = fmt.Sprintf("Malformed IPv4 IHL=%d", ihl)
		return
	}
	totalLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	id := binary.BigEndian.Uint16(data[off+4 : off+6])
	flagsFrag := binary.BigEndian.Uint16(data[off+6 : off+8])
	df := (flagsFrag & 0x4000) != 0
	mf := (flagsFrag & 0x2000) != 0
	fragOff := (flagsFrag & 0x1fff) * 8
	ttl := data[off+8]
	proto := data[off+9]
	srcIP := net.IP(data[off+12 : off+16]).String()
	dstIP := net.IP(data[off+16 : off+20]).String()

	pkt.SrcIP = srcIP
	pkt.DstIP = dstIP
	pkt.ipTTL = ttl
	pkt.ipID = id

	endOff := off + totalLen
	if totalLen == 0 || endOff > len(data) {
		endOff = len(data)
	}
	wireEndOff := off + totalLen
	if totalLen == 0 {
		// Linux TX GSO/TSO offload leaves IPv4 totalLen=0; wire size comes from PCAP OriginalLen
		wireEndOff = pkt.OriginalLen
	}
	if wireEndOff < endOff {
		wireEndOff = endOff
	}

	if detail {
		flagParts := []string{}
		if df {
			flagParts = append(flagParts, "DF")
		}
		if mf {
			flagParts = append(flagParts, "MF")
		}
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Internet Protocol Version 4 (IPv4)",
			Summary: fmt.Sprintf("Src: %s, Dst: %s, TTL: %d", srcIP, dstIP, ttl),
			Offset:  off,
			Length:  ihl,
			Fields: []PacketField{
				{Name: "Header Length", Value: fmt.Sprintf("%d bytes", ihl), Offset: off, Length: 1},
				{Name: "Total Length", Value: fmt.Sprintf("%d", totalLen), Offset: off + 2, Length: 2},
				{Name: "Identification", Value: fmt.Sprintf("0x%04x (%d)", id, id), Offset: off + 4, Length: 2},
				{Name: "Flags / Frag Offset", Value: fmt.Sprintf("%s (offset %d)", strings.Join(flagParts, ","), fragOff), Offset: off + 6, Length: 2},
				{Name: "Time to Live (TTL)", Value: fmt.Sprintf("%d", ttl), Offset: off + 8, Length: 1},
				{Name: "Protocol", Value: fmt.Sprintf("%s (%d)", ipProtoName(proto), proto), Offset: off + 9, Length: 1},
				{Name: "Source IP", Value: srcIP, Offset: off + 12, Length: 4},
				{Name: "Destination IP", Value: dstIP, Offset: off + 16, Length: 4},
			},
		})
	}

	if fragOff > 0 {
		pkt.Protocol = "IPv4"
		pkt.Info = fmt.Sprintf("Fragmented IPv4 proto=%s offset=%d len=%d", ipProtoName(proto), fragOff, endOff-(off+ihl))
		return
	}

	d.dissectL4(pkt, proto, data, off+ihl, endOff, wireEndOff, detail)
}

func (d *Dissector) dissectIPv6(pkt *DecodedPacket, data []byte, off int, detail bool) {
	if off+40 > len(data) {
		pkt.Protocol = "IPv6"
		pkt.Info = "Truncated IPv6 header"
		return
	}
	payloadLen := int(binary.BigEndian.Uint16(data[off+4 : off+6]))
	nextHdr := data[off+6]
	hopLimit := data[off+7]
	srcIP := net.IP(data[off+8 : off+24]).String()
	dstIP := net.IP(data[off+24 : off+40]).String()

	pkt.SrcIP = srcIP
	pkt.DstIP = dstIP
	pkt.ipTTL = hopLimit

	endOff := off + 40 + payloadLen
	if payloadLen == 0 || endOff > len(data) {
		endOff = len(data)
	}
	wireEndOff := off + 40 + payloadLen
	if payloadLen == 0 {
		wireEndOff = pkt.OriginalLen
	}
	if wireEndOff < endOff {
		wireEndOff = endOff
	}

	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Internet Protocol Version 6 (IPv6)",
			Summary: fmt.Sprintf("Src: %s, Dst: %s, Hop Limit: %d", srcIP, dstIP, hopLimit),
			Offset:  off,
			Length:  40,
			Fields: []PacketField{
				{Name: "Payload Length", Value: fmt.Sprintf("%d", payloadLen), Offset: off + 4, Length: 2},
				{Name: "Next Header", Value: fmt.Sprintf("%s (%d)", ipProtoName(nextHdr), nextHdr), Offset: off + 6, Length: 1},
				{Name: "Hop Limit", Value: fmt.Sprintf("%d", hopLimit), Offset: off + 7, Length: 1},
				{Name: "Source IP", Value: srcIP, Offset: off + 8, Length: 16},
				{Name: "Destination IP", Value: dstIP, Offset: off + 24, Length: 16},
			},
		})
	}

	l4Off := off + 40
	// Walk basic IPv6 extension headers (Hop-by-Hop 0, Routing 43, Dest Options 60)
	for (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) && l4Off+2 <= endOff {
		nh := data[l4Off]
		hdrLen := (int(data[l4Off+1]) + 1) * 8
		if l4Off+hdrLen > endOff {
			break
		}
		nextHdr = nh
		l4Off += hdrLen
	}

	d.dissectL4(pkt, nextHdr, data, l4Off, endOff, wireEndOff, detail)
}

func ipProtoName(proto uint8) string {
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 58:
		return "ICMPv6"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("IPProto-%d", proto)
	}
}

func (d *Dissector) dissectL4(pkt *DecodedPacket, proto uint8, data []byte, off, endOff, wireEndOff int, detail bool) {
	if off > endOff {
		off = endOff
	}
	if wireEndOff < endOff {
		wireEndOff = endOff
	}
	switch proto {
	case 6:
		d.dissectTCP(pkt, data, off, endOff, wireEndOff, detail)
	case 17:
		d.dissectUDP(pkt, data, off, endOff, detail)
	case 1:
		d.dissectICMPv4(pkt, data, off, endOff, detail)
	case 58:
		d.dissectICMPv6(pkt, data, off, endOff, detail)
	default:
		pkt.Protocol = ipProtoName(proto)
		pkt.Transport = pkt.Protocol
		pkt.Info = fmt.Sprintf("%s payload %d bytes", pkt.Protocol, endOff-off)
	}
}

func (d *Dissector) dissectICMPv4(pkt *DecodedPacket, data []byte, off, endOff int, detail bool) {
	pkt.Protocol = "ICMP"
	pkt.Transport = "ICMP"
	if pkt.hasLinkMeta {
		pkt.isLocalDup = d.checkAndRecordAnyOther(pkt)
		pkt.Duplicate = pkt.isLocalDup
	}
	if off+4 > endOff {
		pkt.Info = "Truncated ICMP"
		return
	}
	icmpType := data[off]
	icmpCode := data[off+1]
	desc := fmt.Sprintf("Type %d Code %d", icmpType, icmpCode)
	switch icmpType {
	case 8:
		if off+8 <= endOff {
			id := binary.BigEndian.Uint16(data[off+4 : off+6])
			seq := binary.BigEndian.Uint16(data[off+6 : off+8])
			desc = fmt.Sprintf("Echo (ping) request id=0x%04x, seq=%d", id, seq)
		} else {
			desc = "Echo (ping) request"
		}
	case 0:
		if off+8 <= endOff {
			id := binary.BigEndian.Uint16(data[off+4 : off+6])
			seq := binary.BigEndian.Uint16(data[off+6 : off+8])
			desc = fmt.Sprintf("Echo (ping) reply id=0x%04x, seq=%d", id, seq)
		} else {
			desc = "Echo (ping) reply"
		}
	case 3:
		desc = fmt.Sprintf("Destination unreachable (code %d)", icmpCode)
		pkt.Severity = "warn"
	case 11:
		desc = fmt.Sprintf("Time-to-live exceeded (code %d)", icmpCode)
		pkt.Severity = "warn"
	}
	pkt.Info = desc
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Internet Control Message Protocol (ICMP)",
			Summary: desc,
			Offset:  off,
			Length:  endOff - off,
			Fields: []PacketField{
				{Name: "Type", Value: fmt.Sprintf("%d", icmpType), Offset: off, Length: 1},
				{Name: "Code", Value: fmt.Sprintf("%d", icmpCode), Offset: off + 1, Length: 1},
				{Name: "Checksum", Value: fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(data[off+2:off+4])), Offset: off + 2, Length: 2},
			},
		})
	}
}

func (d *Dissector) dissectICMPv6(pkt *DecodedPacket, data []byte, off, endOff int, detail bool) {
	pkt.Protocol = "ICMPv6"
	pkt.Transport = "ICMPv6"
	if pkt.hasLinkMeta {
		pkt.isLocalDup = d.checkAndRecordAnyOther(pkt)
		pkt.Duplicate = pkt.isLocalDup
	}
	if off+4 > endOff {
		pkt.Info = "Truncated ICMPv6"
		return
	}
	t := data[off]
	c := data[off+1]
	desc := fmt.Sprintf("Type %d Code %d", t, c)
	switch t {
	case 128:
		desc = "Echo (ping) request"
	case 129:
		desc = "Echo (ping) reply"
	case 135:
		desc = "Neighbor Solicitation"
	case 136:
		desc = "Neighbor Advertisement"
	case 1:
		desc = fmt.Sprintf("Destination Unreachable (code %d)", c)
		pkt.Severity = "warn"
	}
	pkt.Info = desc
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Internet Control Message Protocol v6 (ICMPv6)",
			Summary: desc,
			Offset:  off,
			Length:  endOff - off,
			Fields: []PacketField{
				{Name: "Type", Value: fmt.Sprintf("%d", t), Offset: off, Length: 1},
				{Name: "Code", Value: fmt.Sprintf("%d", c), Offset: off + 1, Length: 1},
			},
		})
	}
}

func (d *Dissector) dissectTCP(pkt *DecodedPacket, data []byte, off, endOff, wireEndOff int, detail bool) {
	pkt.Protocol = "TCP"
	pkt.Transport = "TCP"
	if off+20 > endOff {
		pkt.Info = "Truncated TCP"
		return
	}
	srcPort := int(binary.BigEndian.Uint16(data[off : off+2]))
	dstPort := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	seq := binary.BigEndian.Uint32(data[off+4 : off+8])
	ack := binary.BigEndian.Uint32(data[off+8 : off+12])
	dataOff := int((data[off+12]>>4)&0x0f) * 4
	if dataOff < 20 || off+dataOff > endOff {
		dataOff = 20
		if off+dataOff > endOff {
			dataOff = endOff - off
		}
	}
	flags := data[off+13]
	win := binary.BigEndian.Uint16(data[off+14 : off+16])
	tcpSum := binary.BigEndian.Uint16(data[off+16 : off+18])

	pkt.SrcPort = srcPort
	pkt.DstPort = dstPort
	pkt.tcpSeq = seq
	pkt.tcpAck = ack
	pkt.tcpFlagBits = flags
	pkt.tcpWindow = win
	pkt.tcpChecksum = tcpSum
	pkt.TCPFlags = formatTCPFlags(flags)

	payloadOff := off + dataOff
	capPayloadLen := 0
	if payloadOff < endOff {
		capPayloadLen = endOff - payloadOff
		pkt.PayloadBytes = data[payloadOff:endOff]
	}
	// Use true wire TCP payload length (from IP header / OriginalLen) so snaplen=1600 truncation
	// of Linux GSO/TSO super-frames does not corrupt endSeq tracking or GSO split deduplication.
	payloadLen := capPayloadLen
	if wireEndOff > payloadOff && wireEndOff-payloadOff > payloadLen {
		payloadLen = wireEndOff - payloadOff
	}

	// Assign canonical stream ID
	streamKey := canonicalTCPStreamKey(pkt.SrcIP, srcPort, pkt.DstIP, dstPort)
	sid, exists := d.streamIDs[streamKey]
	if !exists {
		sid = d.nextStream
		d.nextStream++
		d.streamIDs[streamKey] = sid
	}
	pkt.StreamID = sid

	// Track TCP anomalies & handshake RTT
	dirKey := fmt.Sprintf("%s:%d->%s:%d", pkt.SrcIP, srcPort, pkt.DstIP, dstPort)
	revKey := fmt.Sprintf("%s:%d->%s:%d", pkt.DstIP, dstPort, pkt.SrcIP, srcPort)
	isSYN := (flags & 0x02) != 0
	isACK := (flags & 0x10) != 0
	isRST := (flags & 0x04) != 0
	isFIN := (flags & 0x01) != 0

	// On Linux -i any (SLL / SLL2) captures, local host <-> Docker bridge/veth traffic traverses
	// multiple kernel interfaces within microseconds (and may also be split by GSO/TSO between br-xxx and veth).
	// Detect cross-interface forwarded duplicates & GSO-split copies so they are never misclassified as
	// TCP retransmissions or out-of-order packets.
	if pkt.hasLinkMeta {
		pkt.isLocalDup = d.checkAndRecordAnyTCP(dirKey, pkt, seq, ack, flags, payloadLen)
		pkt.Duplicate = pkt.isLocalDup
	}

	isKeepAlive := false
	if !pkt.isLocalDup {
		// Compute interface-isolated trackerKey (SLL2 ifindex or SLL1 pkttype)
		trackerKey := dirKey
		if pkt.linkIfIndex != 0 {
			trackerKey = fmt.Sprintf("if%d:%s", pkt.linkIfIndex, dirKey)
		} else if pkt.hasLinkMeta {
			trackerKey = fmt.Sprintf("pt%d:%s", pkt.linkPktType, dirKey)
		}

		if isSYN && !isACK {
			d.synTimes[dirKey] = pkt.Timestamp
			// Reset sequence tracker on a new connection SYN (handles client port reuse cleanly)
			delete(d.tcpTrackers, trackerKey)
		} else if isSYN && isACK {
			if t0, ok := d.synTimes[revKey]; ok {
				rtt := pkt.Timestamp.Sub(t0).Seconds() * 1000.0
				if rtt >= 0 && rtt < 30000 {
					d.handshakes = append(d.handshakes, rtt)
				}
				delete(d.synTimes, revKey)
			}
			// Reset server-side sequence tracker on new SYN-ACK as well
			delete(d.tcpTrackers, trackerKey)
		}

		if isRST {
			pkt.Anomaly = "rst"
			pkt.Severity = "error"
		} else if win == 0 && !isSYN && !isFIN {
			pkt.Anomaly = "zero_window"
			pkt.Severity = "warn"
		} else if payloadLen > 0 {
			tr := d.tcpTrackers[trackerKey]
			if tr == nil {
				tr = &tcpDirTracker{seenSeqs: make(map[uint32]bool)}
				d.tcpTrackers[trackerKey] = tr
			}
			endSeq := seq + uint32(payloadLen)
			if !tr.seenAny {
				// Initialize baseline unconditionally so streams with high-bit ISN (>= 2^31)
				// never leave maxEndSeq stuck at 0 due to signed int32(endSeq - 0) < 0.
				tr.seenAny = true
				tr.maxEndSeq = endSeq
				tr.recordSeq(seq)
			} else if payloadLen == 1 && isACK && !isSYN && !isFIN && seq == tr.maxEndSeq-1 {
				// RFC 1122 TCP Keep-Alive 1-byte probe (seq == nextExpected - 1) is normal, not OOO/retrans
				isKeepAlive = true
			} else {
				if tr.seenSeqs[seq] {
					pkt.Anomaly = "retransmission"
					pkt.Severity = "error"
				} else if int32(seq-tr.maxEndSeq) < 0 {
					pkt.Anomaly = "out_of_order"
					pkt.Severity = "warn"
				}
				tr.recordSeq(seq)
				if int32(endSeq-tr.maxEndSeq) > 0 {
					tr.maxEndSeq = endSeq
				}
			}
		}
	}

	pkt.Info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d",
		srcPort, dstPort, pkt.TCPFlags, seq, ack, win, payloadLen)
	if isKeepAlive {
		pkt.Info = "[TCP KEEP-ALIVE] " + pkt.Info
	}

	if detail {
		fields := []PacketField{
			{Name: "Source Port", Value: fmt.Sprintf("%d", srcPort), Offset: off, Length: 2},
			{Name: "Destination Port", Value: fmt.Sprintf("%d", dstPort), Offset: off + 2, Length: 2},
			{Name: "Sequence Number", Value: fmt.Sprintf("%d", seq), Offset: off + 4, Length: 4},
			{Name: "Acknowledgment Number", Value: fmt.Sprintf("%d", ack), Offset: off + 8, Length: 4},
			{Name: "Header Length", Value: fmt.Sprintf("%d bytes", dataOff), Offset: off + 12, Length: 1},
			{Name: "Flags", Value: fmt.Sprintf("0x%02x [%s]", flags, pkt.TCPFlags), Offset: off + 13, Length: 1},
			{Name: "Window Size", Value: fmt.Sprintf("%d", win), Offset: off + 14, Length: 2},
			{Name: "TCP Stream Index", Value: fmt.Sprintf("%d", sid), Offset: off, Length: dataOff},
		}
		if dataOff > 20 && off+dataOff <= endOff {
			if optDesc := parseTCPOptions(data[off+20 : off+dataOff]); optDesc != "" {
				fields = append(fields, PacketField{Name: "Options", Value: optDesc, Offset: off + 20, Length: dataOff - 20})
			}
		}
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Transmission Control Protocol (TCP)",
			Summary: fmt.Sprintf("Src Port: %d, Dst Port: %d, Flags: [%s], Len: %d", srcPort, dstPort, pkt.TCPFlags, payloadLen),
			Offset:  off,
			Length:  dataOff,
			Fields:  fields,
		})
	}

	if capPayloadLen > 0 {
		d.dissectL7(pkt, data, payloadOff, endOff, true, detail)
	}

	// Preserve TCP anomaly prefix even when L7 dissector (HTTP/SIP/TLS/MySQL/Redis) replaced pkt.Info
	if pkt.Anomaly != "" {
		tag := "[" + strings.ToUpper(pkt.Anomaly) + "] "
		if !strings.HasPrefix(pkt.Info, tag) {
			pkt.Info = tag + pkt.Info
		}
	}
}

func formatTCPFlags(flags uint8) string {
	var parts []string
	if flags&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if flags&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if flags&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if flags&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if flags&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if flags&0x20 != 0 {
		parts = append(parts, "URG")
	}
	if flags&0x40 != 0 {
		parts = append(parts, "ECE")
	}
	if flags&0x80 != 0 {
		parts = append(parts, "CWR")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, ",")
}

func parseTCPOptions(opts []byte) string {
	var out []string
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		olen := int(opts[i+1])
		if olen < 2 || i+olen > len(opts) {
			break
		}
		switch kind {
		case 2:
			if olen == 4 {
				out = append(out, fmt.Sprintf("MSS=%d", binary.BigEndian.Uint16(opts[i+2:i+4])))
			}
		case 3:
			if olen == 3 {
				out = append(out, fmt.Sprintf("WS=%d", 1<<opts[i+2]))
			}
		case 4:
			out = append(out, "SACK_PERM")
		case 8:
			if olen == 10 {
				tsval := binary.BigEndian.Uint32(opts[i+2 : i+6])
				tsecr := binary.BigEndian.Uint32(opts[i+6 : i+10])
				out = append(out, fmt.Sprintf("TSval=%d TSecr=%d", tsval, tsecr))
			}
		}
		i += olen
	}
	return strings.Join(out, ", ")
}

func canonicalTCPStreamKey(ipA string, portA int, ipB string, portB int) string {
	a := fmt.Sprintf("%s:%d", ipA, portA)
	b := fmt.Sprintf("%s:%d", ipB, portB)
	if a <= b {
		return a + "<->" + b
	}
	return b + "<->" + a
}

// checkAndRecordAnyTCP detects cross-interface forwarded copies and GSO/TSO-split duplicates
// captured by Linux `-i any` (SLL / SLL2) across bridge + veth pairs within a short time window.
func (d *Dissector) checkAndRecordAnyTCP(dirKey string, pkt *DecodedPacket, seq, ack uint32, flags uint8, payloadLen int) bool {
	const (
		maxWindow     = 15 * time.Millisecond
		sll1TypeWin   = 5 * time.Millisecond
		sll1SameWin   = 2 * time.Millisecond
		maxRecentKeep = 32
	)
	now := pkt.Timestamp
	endSeq := seq + uint32(payloadLen)
	list := d.anyRecentTCP[dirKey]

	// Prune expired entries first
	kept := list[:0]
	for _, item := range list {
		dt := now.Sub(item.ts)
		if dt >= 0 && dt <= maxWindow {
			kept = append(kept, item)
		}
	}

	isDup := false
	for _, prev := range kept {
		dt := now.Sub(prev.ts)
		diffIface := pkt.linkIfIndex != 0 && prev.ifIndex != 0 && pkt.linkIfIndex != prev.ifIndex
		diffPktType := pkt.linkIfIndex == 0 && prev.ifIndex == 0 && pkt.linkPktType != prev.pktType
		sameIfaceKnown := pkt.linkIfIndex != 0 && prev.ifIndex != 0 && pkt.linkIfIndex == prev.ifIndex
		if sameIfaceKnown {
			// Same SLL2 interface index => never treat as a cross-interface duplicate
			continue
		}

		// 1. Exact forwarded duplicate (same seq/ack/flags/len across two interfaces)
		if prev.seq == seq && prev.ack == ack && prev.flags == flags && prev.payloadLen == payloadLen {
			if diffIface {
				isDup = true
				break
			}
			if diffPktType && dt <= sll1TypeWin {
				isDup = true
				break
			}
			if pkt.linkIfIndex == 0 && prev.ifIndex == 0 && dt <= sll1SameWin {
				if (pkt.ipID != 0 && pkt.ipID == prev.ipID) ||
					(pkt.ipID == 0 && pkt.tcpChecksum != 0 && pkt.tcpChecksum == prev.tcpChecksum) {
					isDup = true
					break
				}
			}
		}

		// 2. GSO/TSO split duplicate: br-xxx saw unsegmented big frame [prev.seq, prev.endSeq),
		//    followed microseconds later by veth segmented slice [seq, endSeq) strictly inside it.
		if payloadLen > 0 && prev.payloadLen > payloadLen &&
			int32(seq-prev.seq) >= 0 && int32(endSeq-prev.endSeq) <= 0 {
			if diffIface || (diffPktType && dt <= sll1TypeWin) || (pkt.linkIfIndex == 0 && prev.ifIndex == 0 && dt <= sll1SameWin) {
				isDup = true
				break
			}
		}

		// 3. Reverse GRO coalesced duplicate: veth saw smaller slice first, host saw coalesced frame covering it.
		if payloadLen > 0 && prev.payloadLen > 0 && payloadLen > prev.payloadLen &&
			int32(prev.seq-seq) >= 0 && int32(prev.endSeq-endSeq) <= 0 {
			if diffIface || (diffPktType && dt <= sll1TypeWin) {
				isDup = true
				break
			}
		}
	}

	if !isDup {
		kept = append(kept, recentAnyTCP{
			ts:          now,
			ifIndex:     pkt.linkIfIndex,
			pktType:     pkt.linkPktType,
			ipID:        pkt.ipID,
			seq:         seq,
			endSeq:      endSeq,
			ack:         ack,
			flags:       flags,
			payloadLen:  payloadLen,
			tcpChecksum: pkt.tcpChecksum,
		})
		if len(kept) > maxRecentKeep {
			kept = kept[len(kept)-maxRecentKeep:]
		}
	}
	d.anyRecentTCP[dirKey] = kept
	return isDup
}

// checkAndRecordAnyOther detects cross-interface forwarded UDP/ICMP duplicates on `-i any` captures.
func (d *Dissector) checkAndRecordAnyOther(pkt *DecodedPacket) bool {
	if !pkt.hasLinkMeta || pkt.SrcIP == "" || pkt.DstIP == "" {
		return false
	}
	const (
		maxWindow     = 10 * time.Millisecond
		maxRecentKeep = 24
	)
	key := fmt.Sprintf("%s:%d->%s:%d|%s", pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, pkt.Transport)
	now := pkt.Timestamp
	list := d.anyRecentOther[key]
	kept := list[:0]
	for _, item := range list {
		dt := now.Sub(item.ts)
		if dt >= 0 && dt <= maxWindow {
			kept = append(kept, item)
		}
	}
	isDup := false
	for _, prev := range kept {
		dt := now.Sub(prev.ts)
		if pkt.linkIfIndex != 0 && prev.ifIndex != 0 && pkt.linkIfIndex == prev.ifIndex {
			continue
		}
		if prev.wireLen == pkt.OriginalLen && (pkt.ipID == 0 || prev.ipID == 0 || pkt.ipID == prev.ipID) {
			diffIface := pkt.linkIfIndex != 0 && prev.ifIndex != 0 && pkt.linkIfIndex != prev.ifIndex
			diffPktType := pkt.linkIfIndex == 0 && prev.ifIndex == 0 && pkt.linkPktType != prev.pktType
			if diffIface || (diffPktType && dt <= 5*time.Millisecond) || (pkt.linkIfIndex == 0 && pkt.ipID != 0 && pkt.ipID == prev.ipID && dt <= 2*time.Millisecond) {
				isDup = true
				break
			}
		}
	}
	if !isDup {
		kept = append(kept, recentAnyOther{
			ts:      now,
			ifIndex: pkt.linkIfIndex,
			pktType: pkt.linkPktType,
			ipID:    pkt.ipID,
			proto:   pkt.Transport,
			srcPort: pkt.SrcPort,
			dstPort: pkt.DstPort,
			wireLen: pkt.OriginalLen,
		})
		if len(kept) > maxRecentKeep {
			kept = kept[len(kept)-maxRecentKeep:]
		}
	}
	d.anyRecentOther[key] = kept
	return isDup
}

func (d *Dissector) dissectUDP(pkt *DecodedPacket, data []byte, off, endOff int, detail bool) {
	pkt.Protocol = "UDP"
	pkt.Transport = "UDP"
	if off+8 > endOff {
		pkt.Info = "Truncated UDP"
		return
	}
	srcPort := int(binary.BigEndian.Uint16(data[off : off+2]))
	dstPort := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
	udpLen := int(binary.BigEndian.Uint16(data[off+4 : off+6]))
	pkt.SrcPort = srcPort
	pkt.DstPort = dstPort
	if pkt.hasLinkMeta {
		pkt.isLocalDup = d.checkAndRecordAnyOther(pkt)
		pkt.Duplicate = pkt.isLocalDup
	}

	payloadOff := off + 8
	payloadEnd := endOff
	if udpLen >= 8 && off+udpLen < payloadEnd {
		payloadEnd = off + udpLen
	}
	payloadLen := 0
	if payloadOff < payloadEnd {
		payloadLen = payloadEnd - payloadOff
		pkt.PayloadBytes = data[payloadOff:payloadEnd]
	}

	pkt.Info = fmt.Sprintf("%d → %d Len=%d", srcPort, dstPort, payloadLen)
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "User Datagram Protocol (UDP)",
			Summary: fmt.Sprintf("Src Port: %d, Dst Port: %d, Len: %d", srcPort, dstPort, payloadLen),
			Offset:  off,
			Length:  8,
			Fields: []PacketField{
				{Name: "Source Port", Value: fmt.Sprintf("%d", srcPort), Offset: off, Length: 2},
				{Name: "Destination Port", Value: fmt.Sprintf("%d", dstPort), Offset: off + 2, Length: 2},
				{Name: "Length", Value: fmt.Sprintf("%d", udpLen), Offset: off + 4, Length: 2},
			},
		})
	}

	if payloadLen > 0 {
		d.dissectL7(pkt, data, payloadOff, payloadEnd, false, detail)
	}
}

func (d *Dissector) dissectL7(pkt *DecodedPacket, data []byte, off, endOff int, isTCP bool, detail bool) {
	payload := data[off:endOff]
	if len(payload) == 0 {
		return
	}
	if detail {
		pkt.PayloadText = printablePreview(payload, 2048)
	}

	// 1. DNS (UDP port 53/5353, or TCP port 53 with 2-byte length prefix)
	if !isTCP && (pkt.SrcPort == 53 || pkt.DstPort == 53 || pkt.SrcPort == 5353 || pkt.DstPort == 5353) {
		if dissectDNS(pkt, payload, off, detail) {
			return
		}
	}
	if isTCP && (pkt.SrcPort == 53 || pkt.DstPort == 53) && len(payload) > 14 {
		dnsLen := int(binary.BigEndian.Uint16(payload[0:2]))
		if dnsLen > 12 && dnsLen <= len(payload)-2 {
			if dissectDNS(pkt, payload[2:2+dnsLen], off+2, detail) {
				return
			}
		}
	}

	// 2. SIP (UDP or TCP: RFC 3261 signaling + optional SDP / GB28181 XML body)
	if dissectSIP(pkt, payload, off, detail) {
		return
	}

	// 3. HTTP/1.x
	if isTCP && dissectHTTP(pkt, payload, off, detail) {
		return
	}

	// 3. TLS Record / Handshake (ClientHello SNI, ServerHello)
	if isTCP && dissectTLS(pkt, payload, off, detail) {
		return
	}

	// 4. SSH Banner
	if isTCP && bytes.HasPrefix(payload, []byte("SSH-")) {
		line := firstLine(payload, 120)
		pkt.Protocol = "SSH"
		pkt.Info = "Protocol: " + line
		if detail {
			pkt.Layers = append(pkt.Layers, PacketLayer{
				Name:    "SSH Protocol",
				Summary: line,
				Offset:  off,
				Length:  len(payload),
				Fields:  []PacketField{{Name: "Banner", Value: line, Offset: off, Length: len(line)}},
			})
		}
		return
	}

	// 5. Redis RESP
	if isTCP && (pkt.SrcPort == 6379 || pkt.DstPort == 6379 || pkt.SrcPort == 6380 || pkt.DstPort == 6380) {
		if dissectRedis(pkt, payload, off, detail) {
			return
		}
	}

	// 6. MySQL wire protocol
	if isTCP && (pkt.SrcPort == 3306 || pkt.DstPort == 3306) {
		if dissectMySQL(pkt, payload, off, detail) {
			return
		}
	}
}

func dissectHTTP(pkt *DecodedPacket, payload []byte, off int, detail bool) bool {
	prefixes := []string{"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT ", "HTTP/1."}
	matched := false
	for _, p := range prefixes {
		if len(payload) >= len(p) && string(payload[:len(p)]) == p {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	line := firstLine(payload, 200)
	pkt.Protocol = "HTTP"
	pkt.Info = line
	if strings.HasPrefix(line, "HTTP/") {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			if code, err := strconv.Atoi(parts[1]); err == nil {
				if code >= 500 {
					pkt.Severity = "error"
				} else if code >= 400 && pkt.Severity != "error" {
					pkt.Severity = "warn"
				}
			}
		}
	}
	if !detail {
		return true
	}

	// Split headers and body
	sep := bytes.Index(payload, []byte("\r\n\r\n"))
	hdrBytes := payload
	bodyBytes := []byte(nil)
	if sep >= 0 {
		hdrBytes = payload[:sep]
		bodyBytes = payload[sep+4:]
	}
	lines := strings.Split(strings.ReplaceAll(string(hdrBytes), "\r\n", "\n"), "\n")
	fields := make([]PacketField, 0, len(lines)+1)
	curOff := off
	for i, ln := range lines {
		if i == 0 {
			fields = append(fields, PacketField{Name: "Start Line", Value: ln, Offset: curOff, Length: len(ln)})
		} else if k, v, ok := strings.Cut(ln, ":"); ok {
			fields = append(fields, PacketField{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v), Offset: curOff, Length: len(ln)})
		}
		curOff += len(ln) + 2
	}
	if len(bodyBytes) > 0 {
		fields = append(fields, PacketField{
			Name:   fmt.Sprintf("Body (%d bytes)", len(bodyBytes)),
			Value:  printablePreview(bodyBytes, 512),
			Offset: off + sep + 4,
			Length: len(bodyBytes),
		})
	}
	pkt.Layers = append(pkt.Layers, PacketLayer{
		Name:    "Hypertext Transfer Protocol (HTTP)",
		Summary: line,
		Offset:  off,
		Length:  len(payload),
		Fields:  fields,
	})
	return true
}

var sipRequestPrefixes = []string{
	"INVITE ", "ACK ", "BYE ", "CANCEL ", "REGISTER ", "OPTIONS ",
	"MESSAGE ", "INFO ", "PRACK ", "SUBSCRIBE ", "NOTIFY ", "PUBLISH ",
	"REFER ", "UPDATE ",
}

func dissectSIP(pkt *DecodedPacket, payload []byte, off int, detail bool) bool {
	isResp := bytes.HasPrefix(payload, []byte("SIP/2.0 "))
	isReq := false
	if !isResp {
		for _, p := range sipRequestPrefixes {
			if len(payload) >= len(p) && string(payload[:len(p)]) == p {
				isReq = true
				break
			}
		}
	}
	if !isResp && !isReq {
		return false
	}
	line := firstLine(payload, 220)
	if isReq && !strings.Contains(line, "SIP/2.0") {
		return false
	}

	// Parse header block for summary & optional SDP/XML body
	sep := bytes.Index(payload, []byte("\r\n\r\n"))
	sepLen := 4
	if sep < 0 {
		sep = bytes.Index(payload, []byte("\n\n"))
		sepLen = 2
	}
	hdrBytes := payload
	var bodyBytes []byte
	if sep >= 0 {
		hdrBytes = payload[:sep]
		bodyBytes = payload[sep+sepLen:]
	}

	lines := strings.Split(strings.ReplaceAll(string(hdrBytes), "\r\n", "\n"), "\n")
	var cseq, contentType string
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			switch kl {
			case "cseq":
				cseq = val
			case "content-type", "c":
				contentType = val
			}
		}
	}

	pkt.Protocol = "SIP"
	if isResp {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			if code, err := strconv.Atoi(parts[1]); err == nil {
				if code == 401 || code == 407 {
					pkt.Severity = "warn"
				} else if code >= 400 {
					pkt.Severity = "error"
				}
			}
		}
	}
	if cseq != "" {
		pkt.Info = fmt.Sprintf("%s (CSeq: %s)", line, cseq)
	} else {
		pkt.Info = line
	}

	if !detail {
		return true
	}

	fields := make([]PacketField, 0, len(lines)+2)
	curOff := off
	for i, ln := range lines {
		lineLen := len(ln)
		if i == 0 {
			fields = append(fields, PacketField{Name: "Start Line", Value: ln, Offset: curOff, Length: lineLen})
		} else if k, v, ok := strings.Cut(ln, ":"); ok {
			fields = append(fields, PacketField{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v), Offset: curOff, Length: lineLen})
		}
		// Advance past \r\n or \n
		next := curOff + lineLen
		if next+1 < off+len(payload) && payload[next-off] == '\r' && payload[next-off+1] == '\n' {
			curOff = next + 2
		} else {
			curOff = next + 1
		}
	}

	isSDP := len(bodyBytes) > 0 && (strings.Contains(strings.ToLower(contentType), "sdp") || bytes.HasPrefix(bytes.TrimSpace(bodyBytes), []byte("v=0")))
	if len(bodyBytes) > 0 && !isSDP {
		fields = append(fields, PacketField{
			Name:   fmt.Sprintf("Message Body (%d bytes)", len(bodyBytes)),
			Value:  printablePreview(bodyBytes, 1024),
			Offset: off + sep + sepLen,
			Length: len(bodyBytes),
		})
	}

	sipLen := len(payload)
	if isSDP && sep >= 0 {
		sipLen = sep + sepLen
	}
	pkt.Layers = append(pkt.Layers, PacketLayer{
		Name:    "Session Initiation Protocol (SIP)",
		Summary: pkt.Info,
		Offset:  off,
		Length:  sipLen,
		Fields:  fields,
	})

	if isSDP {
		bodyOff := off + sep + sepLen
		sdpLines := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(bodyBytes)), "\r\n", "\n"), "\n")
		sdpFields := make([]PacketField, 0, len(sdpLines))
		var mediaSummary []string
		sOff := bodyOff
		for _, sl := range sdpLines {
			slTrim := strings.TrimSpace(sl)
			if len(slTrim) >= 2 && slTrim[1] == '=' {
				label := sdpKeyName(slTrim[0])
				val := slTrim[2:]
				sdpFields = append(sdpFields, PacketField{Name: label, Value: val, Offset: sOff, Length: len(sl)})
				if slTrim[0] == 'm' || slTrim[0] == 'c' {
					mediaSummary = append(mediaSummary, slTrim)
				}
			}
			sOff += len(sl) + 2
		}
		summary := fmt.Sprintf("SDP (%d bytes)", len(bodyBytes))
		if len(mediaSummary) > 0 {
			summary = strings.Join(mediaSummary, " | ")
		}
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Session Description Protocol (SDP)",
			Summary: summary,
			Offset:  bodyOff,
			Length:  len(bodyBytes),
			Fields:  sdpFields,
		})
	}
	return true
}

func sdpKeyName(k byte) string {
	switch k {
	case 'v':
		return "Version (v)"
	case 'o':
		return "Owner/Creator (o)"
	case 's':
		return "Session Name (s)"
	case 'c':
		return "Connection Info (c)"
	case 't':
		return "Time Description (t)"
	case 'm':
		return "Media Description (m)"
	case 'a':
		return "Media Attribute (a)"
	case 'y':
		return "SSRC (y)"
	case 'f':
		return "Format (f)"
	default:
		return fmt.Sprintf("Field (%c)", k)
	}
}

func dissectTLS(pkt *DecodedPacket, payload []byte, off int, detail bool) bool {
	if len(payload) < 5 {
		return false
	}
	contentType := payload[0]
	if contentType < 20 || contentType > 23 {
		return false
	}
	major, minor := payload[1], payload[2]
	if major != 3 || minor > 4 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen == 0 || recLen > 16640 {
		return false
	}

	verName := tlsVersionName(major, minor)
	pkt.Protocol = verName

	ctName := tlsContentTypeName(contentType)
	info := ctName
	fields := []PacketField{
		{Name: "Content Type", Value: fmt.Sprintf("%s (%d)", ctName, contentType), Offset: off, Length: 1},
		{Name: "Record Version", Value: verName, Offset: off + 1, Length: 2},
		{Name: "Record Length", Value: fmt.Sprintf("%d", recLen), Offset: off + 3, Length: 2},
	}

	if contentType == 22 && len(payload) >= 9 {
		hsType := payload[5]
		hsName := tlsHandshakeTypeName(hsType)
		info = hsName
		fields = append(fields, PacketField{Name: "Handshake Type", Value: hsName, Offset: off + 5, Length: 1})
		if hsType == 1 && len(payload) >= 43 { // ClientHello
			if sni, sniOff, sniLen := extractTLSSNI(payload[5:]); sni != "" {
				info = fmt.Sprintf("Client Hello (SNI=%s)", sni)
				fields = append(fields, PacketField{Name: "Server Name (SNI)", Value: sni, Offset: off + 5 + sniOff, Length: sniLen})
			}
		} else if hsType == 2 && len(payload) >= 44 { // ServerHello
			shMajor, shMinor := payload[9], payload[10]
			sessLen := int(payload[43])
			csOff := 44 + sessLen
			if csOff+2 <= len(payload) {
				cs := binary.BigEndian.Uint16(payload[csOff : csOff+2])
				info = fmt.Sprintf("Server Hello (%s, Cipher=0x%04x)", tlsVersionName(shMajor, shMinor), cs)
				fields = append(fields, PacketField{Name: "Cipher Suite", Value: fmt.Sprintf("0x%04x", cs), Offset: off + csOff, Length: 2})
			}
		}
	} else if contentType == 21 {
		if recLen == 2 && len(payload) >= 7 {
			// Plaintext TLS Alert: Level 1=Warning (Desc 0=close_notify), Level 2=Fatal
			alertLevel := payload[5]
			alertDesc := payload[6]
			if alertLevel == 2 {
				pkt.Severity = "error"
				info = fmt.Sprintf("Fatal Alert (Desc=%d)", alertDesc)
			} else if alertLevel == 1 && alertDesc == 0 {
				info = "Alert (close_notify)"
			} else {
				if pkt.Severity != "error" {
					pkt.Severity = "warn"
				}
				info = fmt.Sprintf("Alert (Level=%d, Desc=%d)", alertLevel, alertDesc)
			}
		} else {
			// TLS 1.2/1.3 encrypted alert record (typically normal encrypted close_notify)
			info = "Encrypted Alert"
		}
	}

	pkt.Info = info
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Transport Layer Security (" + verName + ")",
			Summary: info,
			Offset:  off,
			Length:  len(payload),
			Fields:  fields,
		})
	}
	return true
}

func tlsVersionName(major, minor byte) string {
	switch {
	case major == 3 && minor == 0:
		return "SSLv3"
	case major == 3 && minor == 1:
		return "TLSv1.0"
	case major == 3 && minor == 2:
		return "TLSv1.1"
	case major == 3 && minor == 3:
		return "TLSv1.2"
	case major == 3 && minor == 4:
		return "TLSv1.3"
	default:
		return "TLS"
	}
}

func tlsContentTypeName(ct byte) string {
	switch ct {
	case 20:
		return "Change Cipher Spec"
	case 21:
		return "Alert"
	case 22:
		return "Handshake"
	case 23:
		return "Application Data"
	default:
		return fmt.Sprintf("Record %d", ct)
	}
}

func tlsHandshakeTypeName(t byte) string {
	switch t {
	case 1:
		return "Client Hello"
	case 2:
		return "Server Hello"
	case 11:
		return "Certificate"
	case 12:
		return "Server Key Exchange"
	case 14:
		return "Server Hello Done"
	case 16:
		return "Client Key Exchange"
	case 20:
		return "Finished"
	default:
		return fmt.Sprintf("Handshake (%d)", t)
	}
}

// extractTLSSNI parses a TLS Handshake ClientHello message (starting at byte 0 = 0x01) to find SNI extension (0x0000).
func extractTLSSNI(hs []byte) (string, int, int) {
	if len(hs) < 39 {
		return "", 0, 0
	}
	pos := 4 + 2 + 32 // hs hdr (4) + ver (2) + random (32)
	if pos >= len(hs) {
		return "", 0, 0
	}
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return "", 0, 0
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return "", 0, 0
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", 0, 0
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0 && extLen >= 5 {
			// Server Name List
			if pos+5 <= end && hs[pos+2] == 0 {
				nameLen := int(binary.BigEndian.Uint16(hs[pos+3 : pos+5]))
				if pos+5+nameLen <= end {
					return string(hs[pos+5 : pos+5+nameLen]), pos + 5, nameLen
				}
			}
		}
		pos += extLen
	}
	return "", 0, 0
}

func dissectDNS(pkt *DecodedPacket, msg []byte, off int, detail bool) bool {
	if len(msg) < 12 {
		return false
	}
	txID := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	qr := (flags & 0x8000) != 0
	rcode := flags & 0x000f
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount > 32 || anCount > 128 {
		return false
	}

	pkt.Protocol = "DNS"
	fields := []PacketField{
		{Name: "Transaction ID", Value: fmt.Sprintf("0x%04x", txID), Offset: off, Length: 2},
		{Name: "Type", Value: map[bool]string{false: "Standard Query", true: "Standard Response"}[qr], Offset: off + 2, Length: 2},
		{Name: "RCODE", Value: dnsRcodeName(rcode), Offset: off + 2, Length: 2},
		{Name: "Questions / Answers", Value: fmt.Sprintf("%d / %d", qdCount, anCount), Offset: off + 4, Length: 4},
	}

	pos := 12
	var qSummaries []string
	for i := 0; i < qdCount && pos < len(msg); i++ {
		qStart := pos
		name, next, ok := readDNSName(msg, pos, 0)
		if !ok || next+4 > len(msg) {
			break
		}
		qType := binary.BigEndian.Uint16(msg[next : next+2])
		pos = next + 4
		qs := fmt.Sprintf("%s %s", dnsTypeName(qType), name)
		qSummaries = append(qSummaries, qs)
		fields = append(fields, PacketField{Name: "Question", Value: qs, Offset: off + qStart, Length: pos - qStart})
	}

	var ansSummaries []string
	for i := 0; i < anCount && pos < len(msg); i++ {
		aStart := pos
		name, next, ok := readDNSName(msg, pos, 0)
		if !ok || next+10 > len(msg) {
			break
		}
		rType := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdStart := next + 10
		if rdStart+rdLen > len(msg) {
			break
		}
		val := decodeDNSRData(msg, rType, rdStart, rdLen)
		pos = rdStart + rdLen
		as := fmt.Sprintf("%s %s (TTL %d) -> %s", dnsTypeName(rType), name, ttl, val)
		ansSummaries = append(ansSummaries, val)
		fields = append(fields, PacketField{Name: "Answer", Value: as, Offset: off + aStart, Length: pos - aStart})
	}

	if !qr {
		pkt.Info = fmt.Sprintf("Standard query 0x%04x %s", txID, strings.Join(qSummaries, ", "))
	} else {
		if rcode != 0 {
			pkt.Severity = "warn"
		}
		ansPart := strings.Join(ansSummaries, ", ")
		if ansPart != "" {
			ansPart = " " + ansPart
		}
		pkt.Info = fmt.Sprintf("Standard response 0x%04x %s %s%s", txID, dnsRcodeName(rcode), strings.Join(qSummaries, ", "), ansPart)
	}

	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Domain Name System (DNS)",
			Summary: pkt.Info,
			Offset:  off,
			Length:  len(msg),
			Fields:  fields,
		})
	}
	return true
}

func readDNSName(msg []byte, pos int, depth int) (string, int, bool) {
	if depth > 8 {
		return "", pos, false
	}
	var labels []string
	origNext := -1
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			pos++
			if origNext < 0 {
				origNext = pos
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", pos, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if origNext < 0 {
				origNext = pos + 2
			}
			sub, _, ok := readDNSName(msg, ptr, depth+1)
			if !ok {
				return "", origNext, false
			}
			if sub != "" {
				labels = append(labels, sub)
			}
			return strings.Join(labels, "."), origNext, true
		}
		pos++
		if pos+l > len(msg) {
			return "", pos, false
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if origNext < 0 {
		origNext = pos
	}
	return strings.Join(labels, "."), origNext, true
}

func decodeDNSRData(msg []byte, rType uint16, rdStart, rdLen int) string {
	rd := msg[rdStart : rdStart+rdLen]
	switch rType {
	case 1: // A
		if rdLen == 4 {
			return net.IP(rd).String()
		}
	case 28: // AAAA
		if rdLen == 16 {
			return net.IP(rd).String()
		}
	case 2, 5, 12: // NS, CNAME, PTR
		if name, _, ok := readDNSName(msg, rdStart, 0); ok {
			return name
		}
	case 15: // MX
		if rdLen > 2 {
			pref := binary.BigEndian.Uint16(rd[0:2])
			if name, _, ok := readDNSName(msg, rdStart+2, 0); ok {
				return fmt.Sprintf("%d %s", pref, name)
			}
		}
	case 16: // TXT
		if rdLen > 1 {
			var parts []string
			for p := 0; p < rdLen; {
				tl := int(rd[p])
				p++
				if p+tl > rdLen {
					break
				}
				parts = append(parts, string(rd[p:p+tl]))
				p += tl
			}
			return strings.Join(parts, " ")
		}
	case 33: // SRV
		if rdLen > 6 {
			prio := binary.BigEndian.Uint16(rd[0:2])
			weight := binary.BigEndian.Uint16(rd[2:4])
			port := binary.BigEndian.Uint16(rd[4:6])
			if name, _, ok := readDNSName(msg, rdStart+6, 0); ok {
				return fmt.Sprintf("%d %d %d %s", prio, weight, port, name)
			}
		}
	}
	return hex.EncodeToString(rd)
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func dnsRcodeName(rc uint16) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE-%d", rc)
	}
}

func dissectRedis(pkt *DecodedPacket, payload []byte, off int, detail bool) bool {
	if len(payload) < 3 {
		return false
	}
	b0 := payload[0]
	if b0 != '*' && b0 != '+' && b0 != '-' && b0 != ':' && b0 != '$' {
		return false
	}
	summary := strings.TrimSpace(printablePreview(payload, 140))
	summary = strings.ReplaceAll(summary, "\r\n", " ")
	pkt.Protocol = "Redis"
	pkt.Info = "RESP: " + summary
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "Redis Serialization Protocol (RESP)",
			Summary: summary,
			Offset:  off,
			Length:  len(payload),
			Fields:  []PacketField{{Name: "Payload", Value: summary, Offset: off, Length: len(payload)}},
		})
	}
	return true
}

func dissectMySQL(pkt *DecodedPacket, payload []byte, off int, detail bool) bool {
	if len(payload) < 5 {
		return false
	}
	pktLen := int(payload[0]) | int(payload[1])<<8 | int(payload[2])<<16
	if pktLen <= 0 || pktLen > 16*1024*1024 {
		return false
	}
	seqID := payload[3]
	cmd := payload[4]
	info := fmt.Sprintf("MySQL Packet seq=%d len=%d", seqID, pktLen)
	if pkt.SrcPort == 3306 && seqID == 0 && cmd == 10 && len(payload) > 6 {
		if nul := bytes.IndexByte(payload[5:], 0); nul > 0 {
			info = fmt.Sprintf("Server Greeting v%s", string(payload[5:5+nul]))
		}
	} else if pkt.DstPort == 3306 && cmd == 0x03 && len(payload) > 5 {
		q := printablePreview(payload[5:], 140)
		info = "COM_QUERY: " + q
	} else if pkt.SrcPort == 3306 && cmd == 0xff && len(payload) > 7 {
		errCode := binary.LittleEndian.Uint16(payload[5:7])
		info = fmt.Sprintf("ERR (%d): %s", errCode, printablePreview(payload[7:], 120))
		pkt.Severity = "error"
	} else if pkt.SrcPort == 3306 && cmd == 0x00 {
		info = "OK Packet"
	}
	pkt.Protocol = "MySQL"
	pkt.Info = info
	if detail {
		pkt.Layers = append(pkt.Layers, PacketLayer{
			Name:    "MySQL Protocol",
			Summary: info,
			Offset:  off,
			Length:  len(payload),
			Fields: []PacketField{
				{Name: "Packet Length", Value: fmt.Sprintf("%d", pktLen), Offset: off, Length: 3},
				{Name: "Sequence ID", Value: fmt.Sprintf("%d", seqID), Offset: off + 3, Length: 1},
				{Name: "Summary", Value: info, Offset: off + 4, Length: len(payload) - 4},
			},
		})
	}
	return true
}

func firstLine(b []byte, maxLen int) string {
	idx := bytes.IndexByte(b, '\n')
	if idx >= 0 {
		b = b[:idx]
	}
	b = bytes.TrimRight(b, "\r")
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	return printablePreview(b, maxLen)
}

func printablePreview(b []byte, maxLen int) string {
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsPrint(r) {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}
