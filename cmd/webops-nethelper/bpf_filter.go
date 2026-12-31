package main

import (
	"encoding/binary"
	"net"
	"regexp"
	"strconv"
	"strings"
)

type portRange struct {
	lo int
	hi int
}

type captureFilter struct {
	excludeSSH bool
	sshCIP     string
	sshCPort   int
	sshSIP     string
	sshSPort   int

	wantProtos map[string]bool
	denyProtos map[string]bool
	wantHosts  map[string]bool
	denyHosts  map[string]bool
	wantNets   []*net.IPNet
	denyNets   []*net.IPNet
	wantPorts  map[int]bool
	denyPorts  map[int]bool
	wantRanges []portRange
	denyRanges []portRange
}

var bpfTokenRe = regexp.MustCompile(`[a-zA-Z0-9.:/_-]+`)

func newCaptureFilter(excludeSSH bool, sshConnEnv, bpfRaw string) *captureFilter {
	f := &captureFilter{
		excludeSSH: excludeSSH,
		wantProtos: map[string]bool{},
		denyProtos: map[string]bool{},
		wantHosts:  map[string]bool{},
		denyHosts:  map[string]bool{},
		wantPorts:  map[int]bool{},
		denyPorts:  map[int]bool{},
	}

	if excludeSSH && strings.TrimSpace(sshConnEnv) != "" {
		fields := strings.Fields(sshConnEnv)
		if len(fields) >= 4 {
			f.sshCIP = fields[0]
			f.sshCPort, _ = strconv.Atoi(fields[1])
			f.sshSIP = fields[2]
			f.sshSPort, _ = strconv.Atoi(fields[3])
		}
	}

	bpfRaw = strings.TrimSpace(bpfRaw)
	if bpfRaw == "" {
		return f
	}

	tokens := bpfTokenRe.FindAllString(strings.ToLower(bpfRaw), -1)
	neg := false
	for i := 0; i < len(tokens); {
		t := tokens[i]
		switch t {
		case "and", "or":
			i++
			continue
		case "not":
			neg = true
			i++
			continue
		case "tcp", "udp", "icmp", "icmp6", "arp":
			if neg {
				f.denyProtos[t] = true
			} else {
				f.wantProtos[t] = true
			}
			neg = false
			i++
			continue
		case "host", "src", "dst":
			if i+1 < len(tokens) {
				nxt := tokens[i+1]
				if nxt == "host" || nxt == "port" || nxt == "net" || nxt == "portrange" {
					i++
					continue
				}
				if neg {
					f.denyHosts[nxt] = true
				} else {
					f.wantHosts[nxt] = true
				}
				neg = false
				i += 2
				continue
			}
		case "net":
			if i+1 < len(tokens) {
				nxt := tokens[i+1]
				if _, cidr, err := net.ParseCIDR(nxt); err == nil {
					if neg {
						f.denyNets = append(f.denyNets, cidr)
					} else {
						f.wantNets = append(f.wantNets, cidr)
					}
				} else if ip := net.ParseIP(nxt); ip != nil {
					if neg {
						f.denyHosts[nxt] = true
					} else {
						f.wantHosts[nxt] = true
					}
				}
				neg = false
				i += 2
				continue
			}
		case "port":
			if i+1 < len(tokens) {
				if p, err := strconv.Atoi(tokens[i+1]); err == nil && p >= 0 && p <= 65535 {
					if neg {
						f.denyPorts[p] = true
					} else {
						f.wantPorts[p] = true
					}
					neg = false
					i += 2
					continue
				}
			}
		case "portrange":
			if i+1 < len(tokens) && strings.Contains(tokens[i+1], "-") {
				parts := strings.SplitN(tokens[i+1], "-", 2)
				lo, e1 := strconv.Atoi(parts[0])
				hi, e2 := strconv.Atoi(parts[1])
				if e1 == nil && e2 == nil && lo >= 0 && hi <= 65535 && lo <= hi {
					pr := portRange{lo: lo, hi: hi}
					if neg {
						f.denyRanges = append(f.denyRanges, pr)
					} else {
						f.wantRanges = append(f.wantRanges, pr)
					}
					neg = false
					i += 2
					continue
				}
			}
		}
		neg = false
		i++
	}
	return f
}

type frameMeta struct {
	proto   string
	srcIP   net.IP
	dstIP   net.IP
	srcStr  string
	dstStr  string
	srcPort int
	dstPort int
}

func parseFrameMeta(frame []byte, isSLL bool) (frameMeta, bool) {
	if isSLL {
		return parseFrameMetaLinkType(frame, 113)
	}
	return parseFrameMetaLinkType(frame, 1)
}

func parseFrameMetaLinkType(frame []byte, linkType uint32) (frameMeta, bool) {
	var off int
	var et uint16

	switch linkType {
	case 0: // DLT_NULL (BSD loopback / utun on macOS: 4-byte host-endian address family)
		if len(frame) < 4 {
			return frameMeta{}, false
		}
		fam := binary.LittleEndian.Uint32(frame[0:4])
		off = 4
		switch fam {
		case 2: // AF_INET
			et = 0x0800
		case 10, 24, 28, 30: // AF_INET6 (macOS=30, FreeBSD=28, OpenBSD=24, Linux=10)
			et = 0x86dd
		default:
			return frameMeta{proto: "other"}, true
		}
	case 12, 101: // DLT_RAW (raw IPv4/IPv6 without L2 header)
		if len(frame) < 1 {
			return frameMeta{}, false
		}
		off = 0
		switch frame[0] >> 4 {
		case 4:
			et = 0x0800
		case 6:
			et = 0x86dd
		default:
			return frameMeta{proto: "other"}, true
		}
	case 113: // DLT_LINUX_SLL
		off = 16
		if len(frame) < off {
			return frameMeta{}, false
		}
		et = binary.BigEndian.Uint16(frame[off-2 : off])
	case 276: // DLT_LINUX_SLL2
		off = 20
		if len(frame) < off {
			return frameMeta{}, false
		}
		et = binary.BigEndian.Uint16(frame[0:2])
	default: // DLT_EN10MB (Ethernet)
		off = 14
		if len(frame) < off {
			return frameMeta{}, false
		}
		et = binary.BigEndian.Uint16(frame[off-2 : off])
	}

	for (et == 0x8100 || et == 0x88a8) && len(frame) >= off+4 {
		et = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	switch et {
	case 0x0806:
		return frameMeta{proto: "arp"}, true
	case 0x0800:
		if len(frame) < off+20 {
			return frameMeta{proto: "ip"}, true
		}
		ihl := int(frame[off]&0x0f) * 4
		if ihl < 20 {
			ihl = 20
		}
		protoN := frame[off+9]
		src := net.IP(frame[off+12 : off+16])
		dst := net.IP(frame[off+16 : off+20])
		m := frameMeta{proto: "ip", srcIP: src, dstIP: dst, srcStr: src.String(), dstStr: dst.String()}
		l4 := off + ihl
		switch protoN {
		case 6:
			m.proto = "tcp"
			if len(frame) >= l4+4 {
				m.srcPort = int(binary.BigEndian.Uint16(frame[l4 : l4+2]))
				m.dstPort = int(binary.BigEndian.Uint16(frame[l4+2 : l4+4]))
			}
		case 17:
			m.proto = "udp"
			if len(frame) >= l4+4 {
				m.srcPort = int(binary.BigEndian.Uint16(frame[l4 : l4+2]))
				m.dstPort = int(binary.BigEndian.Uint16(frame[l4+2 : l4+4]))
			}
		case 1:
			m.proto = "icmp"
		}
		return m, true
	case 0x86dd:
		if len(frame) < off+40 {
			return frameMeta{proto: "ip6"}, true
		}
		nh := frame[off+6]
		src := net.IP(frame[off+8 : off+24])
		dst := net.IP(frame[off+24 : off+40])
		m := frameMeta{proto: "ip6", srcIP: src, dstIP: dst, srcStr: src.String(), dstStr: dst.String()}
		l4 := off + 40
		switch nh {
		case 6:
			m.proto = "tcp"
			if len(frame) >= l4+4 {
				m.srcPort = int(binary.BigEndian.Uint16(frame[l4 : l4+2]))
				m.dstPort = int(binary.BigEndian.Uint16(frame[l4+2 : l4+4]))
			}
		case 17:
			m.proto = "udp"
			if len(frame) >= l4+4 {
				m.srcPort = int(binary.BigEndian.Uint16(frame[l4 : l4+2]))
				m.dstPort = int(binary.BigEndian.Uint16(frame[l4+2 : l4+4]))
			}
		case 58:
			m.proto = "icmp6"
		}
		return m, true
	default:
		return frameMeta{proto: "other"}, true
	}
}

func (f *captureFilter) allow(frame []byte, isSLL bool) bool {
	if isSLL {
		return f.allowLinkType(frame, 113)
	}
	return f.allowLinkType(frame, 1)
}

func (f *captureFilter) allowLinkType(frame []byte, linkType uint32) bool {
	m, ok := parseFrameMetaLinkType(frame, linkType)
	if !ok {
		return true
	}
	if f.excludeSSH && f.sshCIP != "" && m.proto == "tcp" {
		if (m.srcStr == f.sshCIP && m.srcPort == f.sshCPort && m.dstStr == f.sshSIP && m.dstPort == f.sshSPort) ||
			(m.dstStr == f.sshCIP && m.dstPort == f.sshCPort && m.srcStr == f.sshSIP && m.srcPort == f.sshSPort) {
			return false
		}
	}
	if len(f.wantProtos) > 0 && !f.wantProtos[m.proto] {
		return false
	}
	if f.denyProtos[m.proto] {
		return false
	}
	if len(f.wantHosts) > 0 && !f.wantHosts[m.srcStr] && !f.wantHosts[m.dstStr] {
		return false
	}
	if len(f.denyHosts) > 0 && (f.denyHosts[m.srcStr] || f.denyHosts[m.dstStr]) {
		return false
	}
	if len(f.wantNets) > 0 {
		matched := false
		for _, n := range f.wantNets {
			if (m.srcIP != nil && n.Contains(m.srcIP)) || (m.dstIP != nil && n.Contains(m.dstIP)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, n := range f.denyNets {
		if (m.srcIP != nil && n.Contains(m.srcIP)) || (m.dstIP != nil && n.Contains(m.dstIP)) {
			return false
		}
	}
	if len(f.wantPorts) > 0 || len(f.wantRanges) > 0 {
		matched := f.wantPorts[m.srcPort] || f.wantPorts[m.dstPort]
		if !matched {
			for _, pr := range f.wantRanges {
				if (m.srcPort >= pr.lo && m.srcPort <= pr.hi) || (m.dstPort >= pr.lo && m.dstPort <= pr.hi) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if f.denyPorts[m.srcPort] || f.denyPorts[m.dstPort] {
		return false
	}
	for _, pr := range f.denyRanges {
		if (m.srcPort >= pr.lo && m.srcPort <= pr.hi) || (m.dstPort >= pr.lo && m.dstPort <= pr.hi) {
			return false
		}
	}
	return true
}
