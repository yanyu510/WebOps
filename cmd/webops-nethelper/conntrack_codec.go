package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Linux Netfilter ctnetlink constants (ABI stable since Linux 2.6.14).
const (
	nlProtocolNetfilter = 12 // NETLINK_NETFILTER

	nlMsgNoop    = 1
	nlMsgError   = 2
	nlMsgDone    = 3
	nlMsgOverrun = 4

	nlFlagRequest = 0x0001
	nlFlagMulti   = 0x0002
	nlFlagAck     = 0x0004
	nlFlagRoot    = 0x0100
	nlFlagMatch   = 0x0200
	nlFlagDump    = nlFlagRoot | nlFlagMatch
	nlFlagReplace = 0x0100
	nlFlagCreate  = 0x0400

	nlaFNested = 0x8000
	nlaTypeMask = 0x3fff

	nfnlSubsysCTNetlink = 1
	ipctnlMsgCTNew      = 0
	ipctnlMsgCTGet      = 1
	ipctnlMsgCTDelete   = 2

	ctAFUnspec = 0
	ctAFInet   = 2
	ctAFInet6  = 10

	// Top-level CTA_* attributes
	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaStatus        = 3
	ctaProtoInfo     = 4
	ctaNatSrc        = 6
	ctaTimeout       = 7
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaUse           = 11
	ctaID            = 12
	ctaNatDst        = 13
	ctaZone          = 18
	ctaMarkMask      = 20

	// CTA_TUPLE_* attributes
	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaTupleZone  = 3

	// CTA_IP_* attributes
	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	// CTA_PROTO_* attributes
	ctaProtoNum        = 1
	ctaProtoSrcPort    = 2
	ctaProtoDstPort    = 3
	ctaProtoICMPID     = 4
	ctaProtoICMPType   = 5
	ctaProtoICMPCode   = 6
	ctaProtoICMPv6ID   = 7
	ctaProtoICMPv6Type = 8
	ctaProtoICMPv6Code = 9

	// CTA_PROTOINFO_* and TCP state
	ctaProtoInfoTCP      = 1
	ctaProtoInfoTCPState = 1

	// CTA_COUNTERS_* attributes
	ctaCountersPackets   = 1
	ctaCountersBytes     = 2
	ctaCounters32Packets = 3
	ctaCounters32Bytes   = 4

	// CTA_NAT_* attributes
	ctaNatV4MinIP    = 1
	ctaNatV4MaxIP    = 2
	ctaNatProto      = 3
	ctaNatV6MinIP    = 5
	ctaNatV6MaxIP    = 6
	ctaProtoNatMin   = 1
	ctaProtoNatMax   = 2

	// ip_conntrack_status bits
	ipsExpected     uint32 = 1 << 0
	ipsSeenReply    uint32 = 1 << 1
	ipsAssured      uint32 = 1 << 2
	ipsConfirmed    uint32 = 1 << 3
	ipsSrcNat       uint32 = 1 << 4
	ipsDstNat       uint32 = 1 << 5
	ipsFixedTimeout uint32 = 1 << 10
	ipsOffload      uint32 = 1 << 14
	ipsHwOffload    uint32 = 1 << 15
)

type ctHelperTuple struct {
	Family     string `json:"family,omitempty"`
	Protocol   string `json:"protocol"`
	OrigSrc    string `json:"origSrc"`
	OrigDst    string `json:"origDst"`
	OrigSport  int    `json:"origSport,omitempty"`
	OrigDport  int    `json:"origDport,omitempty"`
	ReplySrc   string `json:"replySrc,omitempty"`
	ReplyDst   string `json:"replyDst,omitempty"`
	ReplySport int    `json:"replySport,omitempty"`
	ReplyDport int    `json:"replyDport,omitempty"`
	ICMPType   int    `json:"icmpType,omitempty"`
	ICMPCode   int    `json:"icmpCode,omitempty"`
	ICMPID     int    `json:"icmpId,omitempty"`
	HasICMP    bool   `json:"hasIcmp,omitempty"`
	Zone       int    `json:"zone,omitempty"`
}

type ctHelperRequest struct {
	Action       string          `json:"action"` // dump | delete | update
	MaxEntries   int             `json:"maxEntries,omitempty"`
	Entries      []ctHelperTuple `json:"entries,omitempty"`
	Mode         string          `json:"mode,omitempty"` // update | replace
	Target       *ctHelperTuple  `json:"target,omitempty"`
	Timeout      *int            `json:"timeout,omitempty"`
	Mark         string          `json:"mark,omitempty"`
	State        string          `json:"state,omitempty"`
	Status       string          `json:"status,omitempty"`
	NewDstNAT    string          `json:"newDstNat,omitempty"`
	NewSrcNAT    string          `json:"newSrcNat,omitempty"`
	NewOrigSrc   string          `json:"newOrigSrc,omitempty"`
	NewOrigDst   string          `json:"newOrigDst,omitempty"`
	NewOrigSport int             `json:"newOrigSport,omitempty"`
	NewOrigDport int             `json:"newOrigDport,omitempty"`
}

type ctHelperResponse struct {
	OK        bool     `json:"ok"`
	Lines     []string `json:"lines,omitempty"`
	Count     int      `json:"count,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	Deleted   int      `json:"deleted,omitempty"`
	Updated   int      `json:"updated,omitempty"`
	Failed    int      `json:"failed,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type decodedCTTuple struct {
	srcIP    net.IP
	dstIP    net.IP
	protoNum uint8
	sport    uint16
	dport    uint16
	icmpType uint8
	icmpCode uint8
	icmpID   uint16
	hasICMP  bool
	zone     uint16
}

type decodedCTEntry struct {
	family       uint8
	orig         decodedCTTuple
	reply        decodedCTTuple
	status       uint32
	timeout      uint32
	mark         uint32
	hasMark      bool
	use          uint32
	id           uint32
	hasID        bool
	zone         uint16
	hasZone      bool
	tcpState     uint8
	hasTCPState  bool
	packetsOrig  uint64
	bytesOrig    uint64
	hasCntOrig   bool
	packetsReply uint64
	bytesReply   uint64
	hasCntReply  bool
}

func nlaAlign(n int) int {
	return (n + 3) &^ 3
}

func appendNLA(buf []byte, attrType uint16, payload []byte) []byte {
	attrLen := 4 + len(payload)
	padded := nlaAlign(attrLen)
	start := len(buf)
	buf = append(buf, make([]byte, padded)...)
	binary.NativeEndian.PutUint16(buf[start:start+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[start+2:start+4], attrType)
	copy(buf[start+4:start+4+len(payload)], payload)
	return buf
}

func appendNLAU8(buf []byte, attrType uint16, v uint8) []byte {
	return appendNLA(buf, attrType, []byte{v})
}

func appendNLAU16BE(buf []byte, attrType uint16, v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return appendNLA(buf, attrType, b[:])
}

func appendNLAU32BE(buf []byte, attrType uint16, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return appendNLA(buf, attrType, b[:])
}

func buildNFNetlinkMessage(msgType uint16, flags uint16, seq uint32, family uint8, attrs []byte) []byte {
	totalLen := 16 + 4 + len(attrs)
	buf := make([]byte, totalLen)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(totalLen))
	binary.NativeEndian.PutUint16(buf[4:6], (nfnlSubsysCTNetlink<<8)|msgType)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)
	buf[16] = family
	buf[17] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(buf[18:20], 0)
	copy(buf[20:], attrs)
	return buf
}

func protoNameToNum(name string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "icmp":
		return 1, nil
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	case "dccp":
		return 33, nil
	case "gre":
		return 47, nil
	case "icmpv6":
		return 58, nil
	case "sctp":
		return 132, nil
	case "udplite":
		return 136, nil
	default:
		return 0, fmt.Errorf("unsupported protocol: %s", name)
	}
}

func protoNumToName(num uint8) string {
	switch num {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 33:
		return "dccp"
	case 47:
		return "gre"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	default:
		return strconv.Itoa(int(num))
	}
}

func tcpStateNameToNum(name string) (uint8, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "NONE":
		return 0, nil
	case "SYN_SENT":
		return 1, nil
	case "SYN_RECV":
		return 2, nil
	case "ESTABLISHED":
		return 3, nil
	case "FIN_WAIT":
		return 4, nil
	case "CLOSE_WAIT":
		return 5, nil
	case "LAST_ACK":
		return 6, nil
	case "TIME_WAIT":
		return 7, nil
	case "CLOSE":
		return 8, nil
	case "SYN_SENT2":
		return 9, nil
	default:
		return 0, fmt.Errorf("invalid TCP state: %s", name)
	}
}

func tcpStateNumToName(num uint8) string {
	switch num {
	case 0:
		return "NONE"
	case 1:
		return "SYN_SENT"
	case 2:
		return "SYN_RECV"
	case 3:
		return "ESTABLISHED"
	case 4:
		return "FIN_WAIT"
	case 5:
		return "CLOSE_WAIT"
	case 6:
		return "LAST_ACK"
	case 7:
		return "TIME_WAIT"
	case 8:
		return "CLOSE"
	case 9:
		return "SYN_SENT2"
	default:
		return ""
	}
}

func parseCTMarkSpec(spec string) (val uint32, mask uint32, hasMask bool, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, false, nil
	}
	parts := strings.SplitN(spec, "/", 2)
	v, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 0, 32)
	if err != nil {
		return 0, 0, false, fmt.Errorf("invalid mark value %q: %w", spec, err)
	}
	if len(parts) == 2 {
		m, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 32)
		if err != nil {
			return 0, 0, false, fmt.Errorf("invalid mark mask %q: %w", spec, err)
		}
		return uint32(v), uint32(m), true, nil
	}
	return uint32(v), 0, false, nil
}

func parseCTStatusSpec(spec string) (uint32, bool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, false, nil
	}
	var bits uint32
	for _, p := range strings.Split(spec, ",") {
		switch strings.ToUpper(strings.TrimSpace(p)) {
		case "":
		case "UNSET":
			// explicit zero
		case "EXPECTED":
			bits |= ipsExpected
		case "SEEN_REPLY":
			bits |= ipsSeenReply
		case "ASSURED":
			bits |= ipsAssured
		case "CONFIRMED":
			bits |= ipsConfirmed
		case "FIXED_TIMEOUT":
			bits |= ipsFixedTimeout
		case "OFFLOAD":
			bits |= ipsOffload
		default:
			return 0, false, fmt.Errorf("invalid status flag: %s", p)
		}
	}
	return bits, true, nil
}

func parseNATAddrSpec(spec string, family uint8) (net.IP, uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, 0, nil
	}
	host := spec
	portStr := ""
	if strings.HasPrefix(spec, "[") {
		h, p, err := net.SplitHostPort(spec)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid IPv6 NAT spec %q: %w", spec, err)
		}
		host, portStr = h, p
	} else if strings.Count(spec, ":") == 1 {
		h, p, err := net.SplitHostPort(spec)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid NAT spec %q: %w", spec, err)
		}
		host, portStr = h, p
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid NAT IP: %s", host)
	}
	if family == ctAFInet {
		ip = ip.To4()
		if ip == nil {
			return nil, 0, fmt.Errorf("expected IPv4 NAT address, got %s", host)
		}
	} else {
		if ip.To4() != nil {
			return nil, 0, fmt.Errorf("expected IPv6 NAT address, got %s", host)
		}
		ip = ip.To16()
	}
	var port uint16
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, 0, fmt.Errorf("invalid NAT port: %s", portStr)
		}
		port = uint16(p)
	}
	return ip, port, nil
}

func encodeTupleAttr(attrType uint16, family uint8, protoNum uint8, srcIP, dstIP net.IP, sport, dport int, hasICMP bool, icmpType, icmpCode, icmpID int) ([]byte, error) {
	var ipAttrs []byte
	if family == ctAFInet {
		s4 := srcIP.To4()
		d4 := dstIP.To4()
		if s4 == nil || d4 == nil {
			return nil, fmt.Errorf("expected IPv4 addresses")
		}
		ipAttrs = appendNLA(ipAttrs, ctaIPv4Src, s4)
		ipAttrs = appendNLA(ipAttrs, ctaIPv4Dst, d4)
	} else {
		s6 := srcIP.To16()
		d6 := dstIP.To16()
		if s6 == nil || d6 == nil {
			return nil, fmt.Errorf("expected IPv6 addresses")
		}
		ipAttrs = appendNLA(ipAttrs, ctaIPv6Src, s6)
		ipAttrs = appendNLA(ipAttrs, ctaIPv6Dst, d6)
	}

	var protoAttrs []byte
	protoAttrs = appendNLAU8(protoAttrs, ctaProtoNum, protoNum)
	switch protoNum {
	case 6, 17, 33, 132, 136: // tcp, udp, dccp, sctp, udplite
		protoAttrs = appendNLAU16BE(protoAttrs, ctaProtoSrcPort, uint16(sport))
		protoAttrs = appendNLAU16BE(protoAttrs, ctaProtoDstPort, uint16(dport))
	case 1: // icmp
		if hasICMP {
			protoAttrs = appendNLAU8(protoAttrs, ctaProtoICMPType, uint8(icmpType))
			protoAttrs = appendNLAU8(protoAttrs, ctaProtoICMPCode, uint8(icmpCode))
			protoAttrs = appendNLAU16BE(protoAttrs, ctaProtoICMPID, uint16(icmpID))
		}
	case 58: // icmpv6
		if hasICMP {
			protoAttrs = appendNLAU8(protoAttrs, ctaProtoICMPv6Type, uint8(icmpType))
			protoAttrs = appendNLAU8(protoAttrs, ctaProtoICMPv6Code, uint8(icmpCode))
			protoAttrs = appendNLAU16BE(protoAttrs, ctaProtoICMPv6ID, uint16(icmpID))
		}
	}

	var tupleBody []byte
	tupleBody = appendNLA(tupleBody, nlaFNested|ctaTupleIP, ipAttrs)
	tupleBody = appendNLA(tupleBody, nlaFNested|ctaTupleProto, protoAttrs)
	return appendNLA(nil, nlaFNested|attrType, tupleBody), nil
}

func resolveTupleFamilyAndProto(t ctHelperTuple) (uint8, uint8, net.IP, net.IP, error) {
	protoNum, err := protoNameToNum(t.Protocol)
	if err != nil {
		return 0, 0, nil, nil, err
	}
	srcIP := net.ParseIP(strings.TrimSpace(t.OrigSrc))
	dstIP := net.ParseIP(strings.TrimSpace(t.OrigDst))
	if srcIP == nil || dstIP == nil {
		return 0, 0, nil, nil, fmt.Errorf("invalid origSrc or origDst IP")
	}
	family := uint8(ctAFInet)
	famStr := strings.ToLower(strings.TrimSpace(t.Family))
	if famStr == "ipv6" || (famStr == "" && srcIP.To4() == nil) {
		family = ctAFInet6
	}
	if family == ctAFInet && (srcIP.To4() == nil || dstIP.To4() == nil) {
		return 0, 0, nil, nil, fmt.Errorf("IPv4 family mismatch")
	}
	if family == ctAFInet6 && (srcIP.To4() != nil || dstIP.To4() != nil) {
		return 0, 0, nil, nil, fmt.Errorf("IPv6 family mismatch")
	}
	return family, protoNum, srcIP, dstIP, nil
}

func buildCTDumpMessage(seq uint32, family uint8) []byte {
	return buildNFNetlinkMessage(ipctnlMsgCTGet, nlFlagRequest|nlFlagDump, seq, family, nil)
}

func buildCTDeleteMessage(seq uint32, t ctHelperTuple) ([]byte, error) {
	family, protoNum, srcIP, dstIP, err := resolveTupleFamilyAndProto(t)
	if err != nil {
		return nil, err
	}
	attrs, err := encodeTupleAttr(ctaTupleOrig, family, protoNum, srcIP, dstIP, t.OrigSport, t.OrigDport, t.HasICMP, t.ICMPType, t.ICMPCode, t.ICMPID)
	if err != nil {
		return nil, err
	}
	if t.Zone > 0 {
		attrs = appendNLAU16BE(attrs, ctaZone, uint16(t.Zone))
	}
	return buildNFNetlinkMessage(ipctnlMsgCTDelete, nlFlagRequest|nlFlagAck, seq, family, attrs), nil
}

func buildCTUpdateMessage(seq uint32, req ctHelperRequest) ([]byte, error) {
	if req.Target == nil {
		return nil, fmt.Errorf("missing target tuple")
	}
	t := *req.Target
	family, protoNum, srcIP, dstIP, err := resolveTupleFamilyAndProto(t)
	if err != nil {
		return nil, err
	}
	attrs, err := encodeTupleAttr(ctaTupleOrig, family, protoNum, srcIP, dstIP, t.OrigSport, t.OrigDport, t.HasICMP, t.ICMPType, t.ICMPCode, t.ICMPID)
	if err != nil {
		return nil, err
	}
	if t.Zone > 0 {
		attrs = appendNLAU16BE(attrs, ctaZone, uint16(t.Zone))
	}

	changed := false
	if req.Timeout != nil {
		if *req.Timeout < 1 || *req.Timeout > 864000 {
			return nil, fmt.Errorf("timeout out of range (1-864000)")
		}
		attrs = appendNLAU32BE(attrs, ctaTimeout, uint32(*req.Timeout))
		changed = true
	}
	if strings.TrimSpace(req.Mark) != "" {
		markVal, markMask, hasMask, err := parseCTMarkSpec(req.Mark)
		if err != nil {
			return nil, err
		}
		attrs = appendNLAU32BE(attrs, ctaMark, markVal)
		if hasMask {
			attrs = appendNLAU32BE(attrs, ctaMarkMask, markMask)
		}
		changed = true
	}
	if strings.TrimSpace(req.State) != "" {
		if protoNum != 6 {
			return nil, fmt.Errorf("TCP state only applies to tcp entries")
		}
		stNum, err := tcpStateNameToNum(req.State)
		if err != nil {
			return nil, err
		}
		tcpInfo := appendNLAU8(nil, ctaProtoInfoTCPState, stNum)
		protoInfo := appendNLA(nil, nlaFNested|ctaProtoInfoTCP, tcpInfo)
		attrs = appendNLA(attrs, nlaFNested|ctaProtoInfo, protoInfo)
		changed = true
	}
	if statusBits, hasStatus, err := parseCTStatusSpec(req.Status); err != nil {
		return nil, err
	} else if hasStatus {
		attrs = appendNLAU32BE(attrs, ctaStatus, statusBits)
		changed = true
	}
	if !changed {
		return nil, fmt.Errorf("no mutable fields specified for update")
	}
	// IPCTNL_MSG_CT_NEW without NLM_F_CREATE updates an existing entry in-place
	return buildNFNetlinkMessage(ipctnlMsgCTNew, nlFlagRequest|nlFlagAck, seq, family, attrs), nil
}

func encodeNATAttr(attrType uint16, family uint8, ip net.IP, port uint16) []byte {
	var body []byte
	if family == ctAFInet {
		ip4 := ip.To4()
		body = appendNLA(body, ctaNatV4MinIP, ip4)
		body = appendNLA(body, ctaNatV4MaxIP, ip4)
	} else {
		ip6 := ip.To16()
		body = appendNLA(body, ctaNatV6MinIP, ip6)
		body = appendNLA(body, ctaNatV6MaxIP, ip6)
	}
	if port > 0 {
		var pbody []byte
		pbody = appendNLAU16BE(pbody, ctaProtoNatMin, port)
		pbody = appendNLAU16BE(pbody, ctaProtoNatMax, port)
		body = appendNLA(body, nlaFNested|ctaNatProto, pbody)
	}
	return appendNLA(nil, nlaFNested|attrType, body)
}

func buildCTCreateMessage(seq uint32, req ctHelperRequest) ([]byte, error) {
	if req.Target == nil {
		return nil, fmt.Errorf("missing target tuple")
	}
	t := *req.Target
	if strings.TrimSpace(req.NewOrigSrc) != "" {
		t.OrigSrc = strings.TrimSpace(req.NewOrigSrc)
	}
	if strings.TrimSpace(req.NewOrigDst) != "" {
		t.OrigDst = strings.TrimSpace(req.NewOrigDst)
	}
	if req.NewOrigSport > 0 {
		t.OrigSport = req.NewOrigSport
	}
	if req.NewOrigDport > 0 {
		t.OrigDport = req.NewOrigDport
	}

	family, protoNum, origSrc, origDst, err := resolveTupleFamilyAndProto(t)
	if err != nil {
		return nil, err
	}

	// Build reply tuple: start from inverted orig tuple, then apply optional DstNAT / SrcNAT
	replySrc := origDst
	replyDst := origSrc
	replySport := t.OrigDport
	replyDport := t.OrigSport

	var dstNatIP, srcNatIP net.IP
	var dstNatPort, srcNatPort uint16
	if strings.TrimSpace(req.NewDstNAT) != "" {
		dstNatIP, dstNatPort, err = parseNATAddrSpec(req.NewDstNAT, family)
		if err != nil {
			return nil, err
		}
		replySrc = dstNatIP
		if dstNatPort > 0 {
			replySport = int(dstNatPort)
		}
	}
	if strings.TrimSpace(req.NewSrcNAT) != "" {
		srcNatIP, srcNatPort, err = parseNATAddrSpec(req.NewSrcNAT, family)
		if err != nil {
			return nil, err
		}
		replyDst = srcNatIP
		if srcNatPort > 0 {
			replyDport = int(srcNatPort)
		}
	}

	origAttr, err := encodeTupleAttr(ctaTupleOrig, family, protoNum, origSrc, origDst, t.OrigSport, t.OrigDport, t.HasICMP, t.ICMPType, t.ICMPCode, t.ICMPID)
	if err != nil {
		return nil, err
	}
	replyICMPType := t.ICMPType
	if protoNum == 1 && t.ICMPType == 8 {
		replyICMPType = 0
	} else if protoNum == 58 && t.ICMPType == 128 {
		replyICMPType = 129
	}
	replyAttr, err := encodeTupleAttr(ctaTupleReply, family, protoNum, replySrc, replyDst, replySport, replyDport, t.HasICMP, replyICMPType, t.ICMPCode, t.ICMPID)
	if err != nil {
		return nil, err
	}

	var attrs []byte
	attrs = append(attrs, origAttr...)
	attrs = append(attrs, replyAttr...)

	timeout := 120
	if req.Timeout != nil {
		if *req.Timeout < 1 || *req.Timeout > 864000 {
			return nil, fmt.Errorf("timeout out of range (1-864000)")
		}
		timeout = *req.Timeout
	}
	attrs = appendNLAU32BE(attrs, ctaTimeout, uint32(timeout))

	if protoNum == 6 {
		stateStr := strings.TrimSpace(req.State)
		if stateStr == "" {
			stateStr = "ESTABLISHED"
		}
		stNum, err := tcpStateNameToNum(stateStr)
		if err != nil {
			return nil, err
		}
		tcpInfo := appendNLAU8(nil, ctaProtoInfoTCPState, stNum)
		protoInfo := appendNLA(nil, nlaFNested|ctaProtoInfoTCP, tcpInfo)
		attrs = appendNLA(attrs, nlaFNested|ctaProtoInfo, protoInfo)
	}

	statusBits, hasStatus, err := parseCTStatusSpec(req.Status)
	if err != nil {
		return nil, err
	}
	if dstNatIP != nil {
		attrs = append(attrs, encodeNATAttr(ctaNatDst, family, dstNatIP, dstNatPort)...)
	}
	if srcNatIP != nil {
		attrs = append(attrs, encodeNATAttr(ctaNatSrc, family, srcNatIP, srcNatPort)...)
	}
	if hasStatus {
		attrs = appendNLAU32BE(attrs, ctaStatus, statusBits)
	}

	if strings.TrimSpace(req.Mark) != "" {
		markVal, _, _, err := parseCTMarkSpec(req.Mark)
		if err != nil {
			return nil, err
		}
		attrs = appendNLAU32BE(attrs, ctaMark, markVal)
	}
	if t.Zone > 0 {
		attrs = appendNLAU16BE(attrs, ctaZone, uint16(t.Zone))
	}

	return buildNFNetlinkMessage(ipctnlMsgCTNew, nlFlagRequest|nlFlagAck|nlFlagCreate|nlFlagReplace, seq, family, attrs), nil
}

// walkNLAttrs iterates over netlink attributes in b.
func walkNLAttrs(b []byte, fn func(attrType uint16, payload []byte)) {
	for len(b) >= 4 {
		nlaLen := int(binary.NativeEndian.Uint16(b[0:2]))
		nlaType := binary.NativeEndian.Uint16(b[2:4]) & nlaTypeMask
		if nlaLen < 4 || nlaLen > len(b) {
			break
		}
		fn(nlaType, b[4:nlaLen])
		step := nlaAlign(nlaLen)
		if step <= 0 || step > len(b) {
			break
		}
		b = b[step:]
	}
}

func decodeTuple(b []byte) decodedCTTuple {
	var t decodedCTTuple
	walkNLAttrs(b, func(at uint16, p []byte) {
		switch at {
		case ctaTupleIP:
			walkNLAttrs(p, func(iat uint16, ipb []byte) {
				switch iat {
				case ctaIPv4Src:
					if len(ipb) >= 4 {
						t.srcIP = append(net.IP(nil), ipb[:4]...)
					}
				case ctaIPv4Dst:
					if len(ipb) >= 4 {
						t.dstIP = append(net.IP(nil), ipb[:4]...)
					}
				case ctaIPv6Src:
					if len(ipb) >= 16 {
						t.srcIP = append(net.IP(nil), ipb[:16]...)
					}
				case ctaIPv6Dst:
					if len(ipb) >= 16 {
						t.dstIP = append(net.IP(nil), ipb[:16]...)
					}
				}
			})
		case ctaTupleProto:
			walkNLAttrs(p, func(pat uint16, pb []byte) {
				switch pat {
				case ctaProtoNum:
					if len(pb) >= 1 {
						t.protoNum = pb[0]
					}
				case ctaProtoSrcPort:
					if len(pb) >= 2 {
						t.sport = binary.BigEndian.Uint16(pb[:2])
					}
				case ctaProtoDstPort:
					if len(pb) >= 2 {
						t.dport = binary.BigEndian.Uint16(pb[:2])
					}
				case ctaProtoICMPID, ctaProtoICMPv6ID:
					if len(pb) >= 2 {
						t.icmpID = binary.BigEndian.Uint16(pb[:2])
						t.hasICMP = true
					}
				case ctaProtoICMPType, ctaProtoICMPv6Type:
					if len(pb) >= 1 {
						t.icmpType = pb[0]
						t.hasICMP = true
					}
				case ctaProtoICMPCode, ctaProtoICMPv6Code:
					if len(pb) >= 1 {
						t.icmpCode = pb[0]
						t.hasICMP = true
					}
				}
			})
		case ctaTupleZone:
			if len(p) >= 2 {
				t.zone = binary.BigEndian.Uint16(p[:2])
			}
		}
	})
	return t
}

func decodeCounters(b []byte) (pkts, bytes uint64, ok bool) {
	walkNLAttrs(b, func(at uint16, p []byte) {
		switch at {
		case ctaCountersPackets:
			if len(p) >= 8 {
				pkts = binary.BigEndian.Uint64(p[:8])
				ok = true
			}
		case ctaCountersBytes:
			if len(p) >= 8 {
				bytes = binary.BigEndian.Uint64(p[:8])
				ok = true
			}
		case ctaCounters32Packets:
			if len(p) >= 4 {
				pkts = uint64(binary.BigEndian.Uint32(p[:4]))
				ok = true
			}
		case ctaCounters32Bytes:
			if len(p) >= 4 {
				bytes = uint64(binary.BigEndian.Uint32(p[:4]))
				ok = true
			}
		}
	})
	return pkts, bytes, ok
}

// decodeCTNetlinkPayload parses the payload after the 16-byte nlmsghdr (starting at 4-byte nfgenmsg).
func decodeCTNetlinkPayload(payload []byte) (decodedCTEntry, bool) {
	if len(payload) < 4 {
		return decodedCTEntry{}, false
	}
	e := decodedCTEntry{family: payload[0]}
	walkNLAttrs(payload[4:], func(at uint16, p []byte) {
		switch at {
		case ctaTupleOrig:
			e.orig = decodeTuple(p)
		case ctaTupleReply:
			e.reply = decodeTuple(p)
		case ctaStatus:
			if len(p) >= 4 {
				e.status = binary.BigEndian.Uint32(p[:4])
			}
		case ctaTimeout:
			if len(p) >= 4 {
				e.timeout = binary.BigEndian.Uint32(p[:4])
			}
		case ctaMark:
			if len(p) >= 4 {
				e.mark = binary.BigEndian.Uint32(p[:4])
				e.hasMark = true
			}
		case ctaUse:
			if len(p) >= 4 {
				e.use = binary.BigEndian.Uint32(p[:4])
			}
		case ctaID:
			if len(p) >= 4 {
				e.id = binary.BigEndian.Uint32(p[:4])
				e.hasID = true
			}
		case ctaZone:
			if len(p) >= 2 {
				e.zone = binary.BigEndian.Uint16(p[:2])
				e.hasZone = true
			}
		case ctaProtoInfo:
			walkNLAttrs(p, func(pat uint16, pp []byte) {
				if pat == ctaProtoInfoTCP {
					walkNLAttrs(pp, func(tat uint16, tp []byte) {
						if tat == ctaProtoInfoTCPState && len(tp) >= 1 {
							e.tcpState = tp[0]
							e.hasTCPState = true
						}
					})
				}
			})
		case ctaCountersOrig:
			e.packetsOrig, e.bytesOrig, e.hasCntOrig = decodeCounters(p)
		case ctaCountersReply:
			e.packetsReply, e.bytesReply, e.hasCntReply = decodeCounters(p)
		}
	})
	if e.orig.srcIP == nil || e.orig.dstIP == nil {
		return decodedCTEntry{}, false
	}
	if !e.hasZone && e.orig.zone > 0 {
		e.zone = e.orig.zone
		e.hasZone = true
	}
	return e, true
}

// formatCTCanonicalLine renders a decoded ctnetlink entry into standard `conntrack -L -o extended,id` format.
func formatCTCanonicalLine(e decodedCTEntry) string {
	famName := "ipv4"
	famNum := 2
	if e.family == ctAFInet6 || (e.orig.srcIP != nil && e.orig.srcIP.To4() == nil) {
		famName = "ipv6"
		famNum = 10
	}
	protoName := protoNumToName(e.orig.protoNum)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %d %s %d %d", famName, famNum, protoName, e.orig.protoNum, e.timeout))
	if e.orig.protoNum == 6 && e.hasTCPState {
		if st := tcpStateNumToName(e.tcpState); st != "" {
			sb.WriteByte(' ')
			sb.WriteString(st)
		}
	}

	writeTuple := func(t decodedCTTuple) {
		if t.srcIP == nil || t.dstIP == nil {
			return
		}
		sb.WriteString(" src=")
		sb.WriteString(t.srcIP.String())
		sb.WriteString(" dst=")
		sb.WriteString(t.dstIP.String())
		switch t.protoNum {
		case 6, 17, 33, 132, 136:
			sb.WriteString(" sport=")
			sb.WriteString(strconv.Itoa(int(t.sport)))
			sb.WriteString(" dport=")
			sb.WriteString(strconv.Itoa(int(t.dport)))
		case 1, 58:
			if t.hasICMP {
				sb.WriteString(fmt.Sprintf(" type=%d code=%d id=%d", t.icmpType, t.icmpCode, t.icmpID))
			}
		}
	}

	writeTuple(e.orig)
	if e.hasCntOrig {
		sb.WriteString(fmt.Sprintf(" packets=%d bytes=%d", e.packetsOrig, e.bytesOrig))
	}
	if e.status&ipsSeenReply == 0 {
		sb.WriteString(" [UNREPLIED]")
	}
	writeTuple(e.reply)
	if e.hasCntReply {
		sb.WriteString(fmt.Sprintf(" packets=%d bytes=%d", e.packetsReply, e.bytesReply))
	}
	if e.status&ipsAssured != 0 {
		sb.WriteString(" [ASSURED]")
	}
	if e.status&ipsHwOffload != 0 {
		sb.WriteString(" [HW_OFFLOAD]")
	} else if e.status&ipsOffload != 0 {
		sb.WriteString(" [OFFLOAD]")
	}
	if e.hasMark {
		sb.WriteString(fmt.Sprintf(" mark=%d", e.mark))
	}
	if e.hasZone && e.zone > 0 {
		sb.WriteString(fmt.Sprintf(" zone=%d", e.zone))
	}
	if e.use > 0 {
		sb.WriteString(fmt.Sprintf(" use=%d", e.use))
	}
	if e.hasID {
		sb.WriteString(fmt.Sprintf(" id=%d", e.id))
	}
	return sb.String()
}
