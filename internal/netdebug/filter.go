package netdebug

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// MatchDisplayFilter evaluates a Wireshark-inspired display filter expression against a decoded packet.
// Supported syntax:
//   - Boolean operators: && / and, || / or, ! / not
//   - Bare protocol/flag keywords: tcp, udp, http, dns, tls, ssh, redis, mysql, icmp, icmpv6, arp,
//     tcp.syn, tcp.rst, tcp.fin, tcp.ack, tcp.retrans, anomaly
//   - Comparisons (==, !=, >, <, >=, <=, contains):
//     ip, ip.src, ip.dst, port, tcp.port, udp.port, src.port, dst.port,
//     proto, protocol, tcp.stream, len, frame.len, info, contains
//   - Bare free-text fallback: matches IP, port, protocol, or Info substring.
func MatchDisplayFilter(pkt *DecodedPacket, expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	// Split top-level OR
	orParts := splitLogical(expr, "||", " or ")
	for _, orPart := range orParts {
		andParts := splitLogical(orPart, "&&", " and ")
		allTrue := true
		for _, atom := range andParts {
			if !evalAtom(pkt, strings.TrimSpace(atom)) {
				allTrue = false
				break
			}
		}
		if allTrue {
			return true
		}
	}
	return false
}

func splitLogical(s, sym, word string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	depth := 0
	lower := strings.ToLower(s)
	for i := 0; i < len(s); {
		ch := s[i]
		if inQuote != 0 {
			cur.WriteByte(ch)
			if ch == inQuote {
				inQuote = 0
			}
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			cur.WriteByte(ch)
			i++
			continue
		}
		if ch == '(' {
			depth++
			cur.WriteByte(ch)
			i++
			continue
		}
		if ch == ')' && depth > 0 {
			depth--
			cur.WriteByte(ch)
			i++
			continue
		}
		if depth == 0 {
			if strings.HasPrefix(s[i:], sym) {
				parts = append(parts, cur.String())
				cur.Reset()
				i += len(sym)
				continue
			}
			if strings.HasPrefix(lower[i:], word) {
				parts = append(parts, cur.String())
				cur.Reset()
				i += len(word)
				continue
			}
		}
		cur.WriteByte(ch)
		i++
	}
	parts = append(parts, cur.String())
	return parts
}

func evalAtom(pkt *DecodedPacket, atom string) bool {
	atom = strings.TrimSpace(atom)
	if atom == "" {
		return true
	}
	// Unwrap matching parens
	if strings.HasPrefix(atom, "(") && strings.HasSuffix(atom, ")") {
		return MatchDisplayFilter(pkt, atom[1:len(atom)-1])
	}
	if strings.HasPrefix(atom, "!") {
		return !evalAtom(pkt, strings.TrimSpace(atom[1:]))
	}
	if strings.HasPrefix(strings.ToLower(atom), "not ") {
		return !evalAtom(pkt, strings.TrimSpace(atom[4:]))
	}

	// Check comparison operators
	for _, op := range []string{"==", "!=", ">=", "<=", ">", "<", " contains "} {
		idx := strings.Index(strings.ToLower(atom), op)
		if idx > 0 {
			lhs := strings.ToLower(strings.TrimSpace(atom[:idx]))
			rhs := strings.Trim(strings.TrimSpace(atom[idx+len(op):]), `"'`)
			return evalComparison(pkt, lhs, strings.TrimSpace(op), rhs)
		}
	}

	// Bare keywords
	kw := strings.ToLower(atom)
	switch kw {
	case "tcp":
		return pkt.Transport == "TCP" || strings.EqualFold(pkt.Protocol, "TCP")
	case "udp":
		return pkt.Transport == "UDP" || strings.EqualFold(pkt.Protocol, "UDP")
	case "icmp":
		return strings.EqualFold(pkt.Protocol, "ICMP") || strings.EqualFold(pkt.Transport, "ICMP")
	case "icmpv6":
		return strings.EqualFold(pkt.Protocol, "ICMPv6")
	case "arp":
		return strings.EqualFold(pkt.Protocol, "ARP")
	case "http":
		return strings.EqualFold(pkt.Protocol, "HTTP")
	case "sip":
		return strings.EqualFold(pkt.Protocol, "SIP")
	case "sdp":
		return strings.EqualFold(pkt.Protocol, "SIP") && bytesContainsSDP(pkt.PayloadBytes)
	case "dns":
		return strings.EqualFold(pkt.Protocol, "DNS")
	case "tls", "ssl":
		return strings.HasPrefix(strings.ToUpper(pkt.Protocol), "TLS") || strings.HasPrefix(strings.ToUpper(pkt.Protocol), "SSL")
	case "ssh":
		return strings.EqualFold(pkt.Protocol, "SSH")
	case "redis":
		return strings.EqualFold(pkt.Protocol, "Redis")
	case "mysql":
		return strings.EqualFold(pkt.Protocol, "MySQL")
	case "ipv6":
		return strings.Contains(pkt.SrcIP, ":") || strings.Contains(pkt.DstIP, ":")
	case "tcp.syn", "tcp.flags.syn":
		return strings.Contains(pkt.TCPFlags, "SYN")
	case "tcp.rst", "tcp.flags.rst":
		return strings.Contains(pkt.TCPFlags, "RST")
	case "tcp.fin", "tcp.flags.fin":
		return strings.Contains(pkt.TCPFlags, "FIN")
	case "tcp.ack", "tcp.flags.ack":
		return strings.Contains(pkt.TCPFlags, "ACK")
	case "tcp.retrans", "tcp.analysis.retransmission":
		return pkt.Anomaly == "retransmission"
	case "tcp.ooo", "tcp.out_of_order", "tcp.analysis.out_of_order":
		return pkt.Anomaly == "out_of_order"
	case "tcp.zero_window", "tcp.analysis.zero_window":
		return pkt.Anomaly == "zero_window"
	case "dup", "duplicate":
		return pkt.Duplicate || pkt.isLocalDup
	case "anomaly", "error":
		return pkt.Anomaly != "" || pkt.Severity == "error" || pkt.Severity == "warn"
	}

	// Free-text fallback: search across IPs, ports, protocol, info, payload
	q := strings.ToLower(strings.Trim(atom, `"'`))
	if strings.Contains(strings.ToLower(pkt.SrcIP), q) ||
		strings.Contains(strings.ToLower(pkt.DstIP), q) ||
		strings.Contains(strings.ToLower(pkt.Protocol), q) ||
		strings.Contains(strings.ToLower(pkt.Transport), q) ||
		strings.Contains(strings.ToLower(pkt.Info), q) ||
		strconv.Itoa(pkt.SrcPort) == q ||
		strconv.Itoa(pkt.DstPort) == q {
		return true
	}
	if len(pkt.PayloadBytes) > 0 && strings.Contains(strings.ToLower(string(pkt.PayloadBytes)), q) {
		return true
	}
	return false
}

func evalComparison(pkt *DecodedPacket, lhs, op, rhs string) bool {
	rhsLower := strings.ToLower(rhs)
	switch lhs {
	case "ip", "ip.addr", "host":
		eq := strings.EqualFold(pkt.SrcIP, rhs) || strings.EqualFold(pkt.DstIP, rhs)
		if op == "!=" {
			return !eq
		}
		if op == "contains" {
			return strings.Contains(strings.ToLower(pkt.SrcIP), rhsLower) || strings.Contains(strings.ToLower(pkt.DstIP), rhsLower)
		}
		return eq
	case "ip.src", "src":
		return cmpStr(pkt.SrcIP, op, rhs)
	case "ip.dst", "dst":
		return cmpStr(pkt.DstIP, op, rhs)
	case "port":
		n, err := strconv.Atoi(rhs)
		if err != nil {
			return false
		}
		eq := pkt.SrcPort == n || pkt.DstPort == n
		if op == "!=" {
			return !eq
		}
		return eq
	case "tcp.port":
		if pkt.Transport != "TCP" {
			return false
		}
		n, err := strconv.Atoi(rhs)
		if err != nil {
			return false
		}
		eq := pkt.SrcPort == n || pkt.DstPort == n
		if op == "!=" {
			return !eq
		}
		return eq
	case "udp.port":
		if pkt.Transport != "UDP" {
			return false
		}
		n, err := strconv.Atoi(rhs)
		if err != nil {
			return false
		}
		eq := pkt.SrcPort == n || pkt.DstPort == n
		if op == "!=" {
			return !eq
		}
		return eq
	case "src.port", "tcp.srcport", "udp.srcport":
		n, _ := strconv.Atoi(rhs)
		return cmpInt(pkt.SrcPort, op, n)
	case "dst.port", "tcp.dstport", "udp.dstport":
		n, _ := strconv.Atoi(rhs)
		return cmpInt(pkt.DstPort, op, n)
	case "proto", "protocol":
		if op == "contains" {
			return strings.Contains(strings.ToLower(pkt.Protocol), rhsLower) || strings.Contains(strings.ToLower(pkt.Transport), rhsLower)
		}
		eq := strings.EqualFold(pkt.Protocol, rhs) || strings.EqualFold(pkt.Transport, rhs)
		if op == "!=" {
			return !eq
		}
		return eq
	case "tcp.stream", "stream":
		n, err := strconv.Atoi(rhs)
		if err != nil {
			return false
		}
		return cmpInt(pkt.StreamID, op, n)
	case "len", "frame.len":
		n, err := strconv.Atoi(rhs)
		if err != nil {
			return false
		}
		return cmpInt(pkt.OriginalLen, op, n)
	case "info":
		return cmpStr(pkt.Info, op, rhs)
	case "payload", "data", "frame":
		if op == "contains" {
			return strings.Contains(strings.ToLower(string(pkt.PayloadBytes)), rhsLower) ||
				strings.Contains(strings.ToLower(pkt.Info), rhsLower)
		}
		return false
	}
	return false
}

func cmpStr(a, op, b string) bool {
	switch op {
	case "==":
		return strings.EqualFold(a, b)
	case "!=":
		return !strings.EqualFold(a, b)
	case "contains":
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	default:
		return false
	}
}

func cmpInt(a int, op string, b int) bool {
	switch op {
	case "==":
		return a == b
	case "!=":
		return a != b
	case ">":
		return a > b
	case "<":
		return a < b
	case ">=":
		return a >= b
	case "<=":
		return a <= b
	default:
		return false
	}
}

func bytesContainsSDP(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	s := strings.ToLower(string(b))
	return strings.Contains(s, "application/sdp") || strings.Contains(s, "\nv=0") || strings.Contains(s, "\r\nv=0")
}

// ReadCapturePackets reads a stored .pcap/.pcapng file, applies an optional Display Filter,
// and returns paginated packets (summary mode) along with total matched count.
func ReadCapturePackets(filePath, filter string, offset, limit int) (packets []*DecodedPacket, totalMatched int, totalAll int, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, 0, 0, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return nil, 0, 0, err
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if offset < 0 {
		offset = 0
	}

	dis := NewDissector()
	packets = make([]*DecodedPacket, 0, minInt(limit, 512))
	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// Return what we decoded so far on truncated trailing frame
			break
		}
		totalAll++
		pkt := dis.Dissect(raw, false)
		if !MatchDisplayFilter(pkt, filter) {
			continue
		}
		if totalMatched >= offset && len(packets) < limit {
			packets = append(packets, pkt)
		}
		totalMatched++
	}
	return packets, totalMatched, totalAll, nil
}

// ReadPacketDetail decodes a specific 1-based packet number with full protocol tree layers and Hex bytes.
func ReadPacketDetail(filePath string, packetNum int) (*DecodedPacket, error) {
	if packetNum < 1 {
		return nil, fmt.Errorf("invalid packet number")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return nil, err
	}
	dis := NewDissector()
	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			return nil, fmt.Errorf("packet #%d not found", packetNum)
		}
		if rerr != nil {
			return nil, rerr
		}
		needDetail := dis.seqNum+1 == packetNum
		pkt := dis.Dissect(raw, needDetail)
		if pkt.Number == packetNum {
			return pkt, nil
		}
	}
}

// FollowTCPStream reconstructs bidirectional conversation segments for a given TCP stream ID.
func FollowTCPStream(filePath string, streamID int, maxBytes int) (*TCPStreamResult, error) {
	if streamID < 0 {
		return nil, fmt.Errorf("invalid stream id")
	}
	if maxBytes <= 0 {
		maxBytes = 512 * 1024
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return nil, err
	}

	dis := NewDissector()
	res := &TCPStreamResult{
		StreamID: streamID,
		Segments: []TCPStreamSegment{},
	}
	totalCaptured := 0

	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		pkt := dis.Dissect(raw, false)
		if pkt.StreamID != streamID {
			continue
		}
		// Skip cross-interface -i any duplicates and TCP retransmissions so stream text never duplicates
		if pkt.isLocalDup || pkt.Anomaly == "retransmission" {
			continue
		}
		res.PacketCount++
		src := fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.SrcPort)
		dst := fmt.Sprintf("%s:%d", pkt.DstIP, pkt.DstPort)
		if res.ClientAddr == "" {
			res.ClientAddr = src
			res.ServerAddr = dst
		}
		if len(pkt.PayloadBytes) == 0 {
			continue
		}
		dir := "server"
		if src == res.ClientAddr {
			dir = "client"
			res.ClientBytes += len(pkt.PayloadBytes)
		} else {
			res.ServerBytes += len(pkt.PayloadBytes)
		}
		chunk := pkt.PayloadBytes
		if totalCaptured >= maxBytes {
			continue
		}
		if totalCaptured+len(chunk) > maxBytes {
			chunk = chunk[:maxBytes-totalCaptured]
		}
		totalCaptured += len(chunk)
		res.Segments = append(res.Segments, TCPStreamSegment{
			PacketNumber: pkt.Number,
			Timestamp:    pkt.Timestamp,
			Direction:    dir,
			Src:          src,
			Dst:          dst,
			Length:       len(chunk),
			Text:         printablePreview(chunk, len(chunk)),
			Hex:          hex.EncodeToString(chunk),
		})
	}
	if res.PacketCount == 0 {
		return nil, fmt.Errorf("TCP stream %d not found", streamID)
	}
	return res, nil
}

// ComputeCaptureStats analyzes a capture file for protocol breakdown, top talkers, and TCP health.
func ComputeCaptureStats(filePath, filter string) (*CaptureStats, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return nil, err
	}

	dis := NewDissector()
	protoMap := make(map[string]*ProtocolStat)
	talkerMap := make(map[string]*TalkerStat)
	stats := &CaptureStats{
		Protocols:  []ProtocolStat{},
		TopTalkers: []TalkerStat{},
	}

	var firstSec, lastSec float64
	seen := false
	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		pkt := dis.Dissect(raw, false)
		if !MatchDisplayFilter(pkt, filter) {
			continue
		}
		if pkt.isLocalDup {
			continue
		}
		if !seen {
			firstSec = pkt.RelativeSec
			seen = true
		}
		lastSec = pkt.RelativeSec
		stats.TotalPackets++
		stats.TotalBytes += int64(pkt.OriginalLen)

		ps := protoMap[pkt.Protocol]
		if ps == nil {
			ps = &ProtocolStat{Protocol: pkt.Protocol}
			protoMap[pkt.Protocol] = ps
		}
		ps.Packets++
		ps.Bytes += int64(pkt.OriginalLen)

		if pkt.SrcIP != "" && pkt.DstIP != "" {
			tk := pkt.SrcIP + "|" + pkt.DstIP + "|" + pkt.Protocol
			ts := talkerMap[tk]
			if ts == nil {
				ts = &TalkerStat{SrcIP: pkt.SrcIP, DstIP: pkt.DstIP, Protocol: pkt.Protocol}
				talkerMap[tk] = ts
			}
			ts.Packets++
			ts.Bytes += int64(pkt.OriginalLen)
		}

		switch pkt.Anomaly {
		case "retransmission":
			stats.TCPAnomalies.Retransmissions++
		case "out_of_order":
			stats.TCPAnomalies.OutOfOrder++
		case "rst":
			stats.TCPAnomalies.RSTCount++
		case "zero_window":
			stats.TCPAnomalies.ZeroWindow++
		}
	}

	if seen && lastSec >= firstSec {
		stats.DurationSec = lastSec - firstSec
	}

	for _, ps := range protoMap {
		if stats.TotalPackets > 0 {
			ps.Percent = float64(ps.Packets) * 100.0 / float64(stats.TotalPackets)
		}
		stats.Protocols = append(stats.Protocols, *ps)
	}
	sort.Slice(stats.Protocols, func(i, j int) bool {
		return stats.Protocols[i].Packets > stats.Protocols[j].Packets
	})

	for _, ts := range talkerMap {
		stats.TopTalkers = append(stats.TopTalkers, *ts)
	}
	sort.Slice(stats.TopTalkers, func(i, j int) bool {
		return stats.TopTalkers[i].Bytes > stats.TopTalkers[j].Bytes
	})
	if len(stats.TopTalkers) > 15 {
		stats.TopTalkers = stats.TopTalkers[:15]
	}

	rtts := dis.HandshakeRTTs()
	if len(rtts) > 0 {
		sum := 0.0
		for _, r := range rtts {
			sum += r
		}
		stats.TCPAnomalies.HandshakeCount = len(rtts)
		stats.TCPAnomalies.AvgHandshakeMs = sum / float64(len(rtts))
	}
	return stats, nil
}

// ExportFilteredPCAP streams matching packets from filePath into w as a standard Wireshark .pcap file.
func ExportFilteredPCAP(filePath, filter string, w io.Writer) (int, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return 0, err
	}
	dis := NewDissector()
	var pw *PCAPWriter
	written := 0

	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		pkt := dis.Dissect(raw, false)
		if !MatchDisplayFilter(pkt, filter) {
			continue
		}
		if pw == nil {
			pw = NewPCAPWriter(w, pr.Snaplen(), raw.LinkType)
			if err := pw.WriteHeader(); err != nil {
				return written, err
			}
		}
		if err := pw.WritePacket(raw.Timestamp, raw.Data, raw.OriginalLen); err != nil {
			return written, err
		}
		written++
	}
	if pw == nil {
		// Write empty valid PCAP header so Wireshark opens cleanly
		pw = NewPCAPWriter(w, 65535, pr.LinkType())
		_ = pw.WriteHeader()
	}
	return written, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
