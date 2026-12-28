//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ---- Pure-Go Linux Socket Inspector (/proc/net/* + /proc/<pid>/fd inode->PID/process mapping) ----

type helperSocketEntry struct {
	Protocol   string  `json:"protocol"`
	State      string  `json:"state"`
	LocalAddr  string  `json:"localAddr"`
	LocalPort  int     `json:"localPort"`
	RemoteAddr string  `json:"remoteAddr"`
	RemotePort int     `json:"remotePort"`
	RecvQ      int     `json:"recvQ"`
	SendQ      int     `json:"sendQ"`
	PID        int     `json:"pid,omitempty"`
	Process    string  `json:"process,omitempty"`
	Retrans    int     `json:"retrans,omitempty"`
}

type procInfo struct {
	pid  int
	comm string
}

func runSocketsInspect() error {
	inodeMap := buildSocketInodeMap()
	stateCounts := make(map[string]int)
	var sockets []helperSocketEntry

	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/net/" + proto)
		if err != nil {
			continue
		}
		isV6 := strings.HasSuffix(proto, "6")
		isUDP := strings.HasPrefix(proto, "udp")
		lines := strings.Split(string(data), "\n")
		for i, ln := range lines {
			if i == 0 && strings.Contains(ln, "local_address") {
				continue
			}
			f := strings.Fields(ln)
			if len(f) < 10 {
				continue
			}
			lAddr, lPort := parseLinuxProcAddr(f[1], isV6)
			rAddr, rPort := parseLinuxProcAddr(f[2], isV6)
			stHex, _ := strconv.ParseInt(f[3], 16, 32)
			state := procStateName(int(stHex), isUDP)
			var sendQ, recvQ int
			if tx, rx, ok := strings.Cut(f[4], ":"); ok {
				sv, _ := strconv.ParseInt(tx, 16, 32)
				rv, _ := strconv.ParseInt(rx, 16, 32)
				sendQ, recvQ = int(sv), int(rv)
			}
			retrans, _ := strconv.Atoi(f[6])
			inode := f[9]

			ent := helperSocketEntry{
				Protocol:   proto,
				State:      state,
				LocalAddr:  lAddr,
				LocalPort:  lPort,
				RemoteAddr: rAddr,
				RemotePort: rPort,
				RecvQ:      recvQ,
				SendQ:      sendQ,
				Retrans:    retrans,
			}
			if pi, ok := inodeMap[inode]; ok {
				ent.PID = pi.pid
				ent.Process = pi.comm
			}
			sockets = append(sockets, ent)
			stateCounts[state]++
			if len(sockets) >= 4000 {
				break
			}
		}
		if len(sockets) >= 4000 {
			break
		}
	}

	return writeJSON(map[string]any{
		"engine":      "go_helper",
		"stateCounts": stateCounts,
		"total":       len(sockets),
		"sockets":     sockets,
	})
}

func buildSocketInodeMap() map[string]procInfo {
	out := make(map[string]procInfo, 256)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := target[len("socket:[") : len(target)-1]
				if comm == "" {
					if b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
						comm = strings.TrimSpace(string(b))
					}
				}
				out[inode] = procInfo{pid: pid, comm: comm}
			}
		}
	}
	return out
}

func parseLinuxProcAddr(tok string, isV6 bool) (string, int) {
	ipHex, portHex, ok := strings.Cut(tok, ":")
	if !ok {
		return tok, 0
	}
	p64, _ := strconv.ParseInt(portHex, 16, 32)
	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return ipHex, int(p64)
	}
	if !isV6 && len(b) == 4 {
		return net.IPv4(b[3], b[2], b[1], b[0]).String(), int(p64)
	}
	if isV6 && len(b) == 16 {
		var ip [16]byte
		for w := 0; w < 4; w++ {
			ip[w*4+0] = b[w*4+3]
			ip[w*4+1] = b[w*4+2]
			ip[w*4+2] = b[w*4+1]
			ip[w*4+3] = b[w*4+0]
		}
		return net.IP(ip[:]).String(), int(p64)
	}
	return ipHex, int(p64)
}

func procStateName(code int, isUDP bool) string {
	switch code {
	case 0x01:
		return "ESTABLISHED"
	case 0x02:
		return "SYN-SENT"
	case 0x03:
		return "SYN-RECV"
	case 0x04:
		return "FIN-WAIT-1"
	case 0x05:
		return "FIN-WAIT-2"
	case 0x06:
		return "TIME-WAIT"
	case 0x07:
		if isUDP {
			return "UNCONN"
		}
		return "CLOSE"
	case 0x08:
		return "CLOSE-WAIT"
	case 0x09:
		return "LAST-ACK"
	case 0x0A:
		return "LISTEN"
	case 0x0B:
		return "CLOSING"
	default:
		return fmt.Sprintf("STATE-%02X", code)
	}
}

// ---- Pure-Go Linux Path Diagnostics: Ping / Traceroute / MTR / Path MTU Discovery ----

type pathDiagCfg struct {
	Mode       string `json:"mode"` // ping | mtr | traceroute | mtu
	Target     string `json:"target"`
	Count      int    `json:"count"`
	MaxHops    int    `json:"maxHops"`
	UseNumeric bool   `json:"useNumeric"`
}

type pathHop struct {
	Hop     int     `json:"hop"`
	Host    string  `json:"host"`
	LossPct float64 `json:"lossPct"`
	Sent    int     `json:"sent"`
	LastMs  float64 `json:"lastMs"`
	AvgMs   float64 `json:"avgMs"`
	BestMs  float64 `json:"bestMs"`
	WorstMs float64 `json:"worstMs"`
	StDevMs float64 `json:"stdevMs"`
}

const (
	linuxIPRecverr      = 11
	linuxIPMTUDiscover  = 10
	linuxIPPMTUDiscDo   = 2
	linuxMsgErrQueue    = 0x2000
	linuxSoEEOriginICMP = 2
	linuxSoEEOriginLoc  = 1
)

type sockExtendedErr struct {
	Errno  uint32
	Origin uint8
	Type   uint8
	Code   uint8
	Pad    uint8
	Info   uint32
	Data   uint32
}

func runPathDiag() error {
	var cfg pathDiagCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "ping"
	}
	count := cfg.Count
	if count <= 0 {
		count = 5
	}
	if count > 20 {
		count = 20
	}
	maxHops := cfg.MaxHops
	if maxHops <= 0 {
		maxHops = 20
	}
	if maxHops > 35 {
		maxHops = 35
	}

	dstIP, err := resolveIPv4Target(cfg.Target)
	if err != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"mode":      mode,
			"target":    cfg.Target,
			"reachable": false,
			"error":     err.Error(),
		})
	}

	switch mode {
	case "ping":
		return runGoPing(cfg.Target, dstIP, count)
	case "traceroute":
		return runGoTraceOrMTR(cfg.Target, dstIP, "traceroute", 3, maxHops, cfg.UseNumeric)
	case "mtr":
		return runGoTraceOrMTR(cfg.Target, dstIP, "mtr", count, maxHops, cfg.UseNumeric)
	case "mtu":
		return runGoPathMTU(cfg.Target, dstIP)
	default:
		return fmt.Errorf("unsupported path mode: %s", mode)
	}
}

func resolveIPv4Target(target string) (net.IP, error) {
	if ip := net.ParseIP(target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("IPv6 path diagnostics target %q: IPv4 address required", target)
	}
	ips, err := net.LookupIP(target)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", target, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address found for %q", target)
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func openICMPSocket() (fd int, isRaw bool, err error) {
	// Tier 1: Unprivileged Linux DGRAM ICMP socket (works without root on modern Linux)
	fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err == nil {
		return fd, false, nil
	}
	// Tier 2: Raw ICMP socket (requires root / CAP_NET_RAW)
	fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err == nil {
		return fd, true, nil
	}
	return -1, false, err
}

func icmpEchoOnce(fd int, isRaw bool, dst net.IP, id, seq uint16, payloadLen int, timeout time.Duration) (float64, int, error) {
	pkt := make([]byte, 8+payloadLen)
	pkt[0] = 8 // Echo Request
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	for i := 8; i < len(pkt); i++ {
		pkt[i] = byte(i & 0xff)
	}
	binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], dst.To4())

	t0 := time.Now()
	if err := syscall.Sendto(fd, pkt, 0, &sa); err != nil {
		return 0, 0, err
	}

	deadline := time.Now().Add(timeout)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		tv := syscall.Timeval{Sec: int64(rem / time.Second), Usec: int64((rem % time.Second) / time.Microsecond)}
		if tv.Sec == 0 && tv.Usec < 10000 {
			tv.Usec = 10000
		}
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, rerr := syscall.Recvfrom(fd, buf, 0)
		if rerr != nil {
			return 0, 0, rerr
		}
		off := 0
		ttl := 64
		if isRaw {
			if n < 28 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			ttl = int(buf[8])
			if n < ihl+8 {
				continue
			}
			off = ihl
		}
		if n-off < 8 {
			continue
		}
		if buf[off] != 0 { // not Echo Reply
			continue
		}
		rSeq := binary.BigEndian.Uint16(buf[off+6 : off+8])
		if isRaw {
			rID := binary.BigEndian.Uint16(buf[off+4 : off+6])
			if rID != id {
				continue
			}
		}
		if rSeq == seq {
			return round2(time.Since(t0).Seconds() * 1000.0), ttl, nil
		}
	}
	return 0, 0, fmt.Errorf("timeout")
}

func runGoPing(target string, dst net.IP, count int) error {
	fd, isRaw, err := openICMPSocket()
	if err != nil {
		// Fallback to TCP RTT ping if ICMP is completely blocked in unprivileged container
		return runGoTCPPingFallback(target, dst, count, err)
	}
	defer syscall.Close(fd)

	id := uint16(os.Getpid() & 0xffff)
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-PING %s (%s) 56(84) bytes of data.\n", target, dst.String()))

	var rtts []float64
	for seq := 1; seq <= count; seq++ {
		ms, ttl, perr := icmpEchoOnce(fd, isRaw, dst, id, uint16(seq), 56, 2*time.Second)
		if perr == nil {
			rtts = append(rtts, ms)
			raw.WriteString(fmt.Sprintf("64 bytes from %s: icmp_seq=%d ttl=%d time=%.2f ms\n", dst.String(), seq, ttl, ms))
		} else {
			raw.WriteString(fmt.Sprintf("Request timeout for icmp_seq=%d (%v)\n", seq, perr))
		}
		if seq < count {
			time.Sleep(250 * time.Millisecond)
		}
	}

	lossPct := round2(float64(count-len(rtts)) * 100.0 / float64(count))
	minMs, avgMs, maxMs := calcRTTStats(rtts)
	raw.WriteString(fmt.Sprintf("\n--- %s ping statistics ---\n%d packets transmitted, %d received, %.1f%% packet loss\n",
		target, count, len(rtts), lossPct))
	if len(rtts) > 0 {
		raw.WriteString(fmt.Sprintf("rtt min/avg/max = %.2f/%.2f/%.2f ms\n", minMs, avgMs, maxMs))
	}

	return writeJSON(map[string]any{
		"engine":    "go_icmp",
		"mode":      "ping",
		"target":    target,
		"reachable": len(rtts) > 0,
		"lossPct":   lossPct,
		"minMs":     minMs,
		"avgMs":     avgMs,
		"maxMs":     maxMs,
		"hops":      []any{},
		"rawOutput": strings.TrimSpace(raw.String()),
	})
}

func runGoTCPPingFallback(target string, dst net.IP, count int, icmpErr error) error {
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-TCP-PING %s (%s) [ICMP unavailable: %v]\n", target, dst.String(), icmpErr))
	ports := []int{443, 80, 22}
	var rtts []float64
	for i := 1; i <= count; i++ {
		var ok bool
		for _, p := range ports {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(dst.String(), strconv.Itoa(p)), 1500*time.Millisecond)
			ms := round2(time.Since(t0).Seconds() * 1000.0)
			if err == nil {
				_ = c.Close()
				rtts = append(rtts, ms)
				raw.WriteString(fmt.Sprintf("seq=%d tcp://%s:%d open time=%.2f ms\n", i, dst.String(), p, ms))
				ok = true
				break
			}
			// Connection refused still proves L3 host reachability!
			if strings.Contains(strings.ToLower(err.Error()), "refused") {
				rtts = append(rtts, ms)
				raw.WriteString(fmt.Sprintf("seq=%d tcp://%s:%d reachable (RST) time=%.2f ms\n", i, dst.String(), p, ms))
				ok = true
				break
			}
		}
		if !ok {
			raw.WriteString(fmt.Sprintf("seq=%d timeout\n", i))
		}
		if i < count {
			time.Sleep(200 * time.Millisecond)
		}
	}
	lossPct := round2(float64(count-len(rtts)) * 100.0 / float64(count))
	minMs, avgMs, maxMs := calcRTTStats(rtts)
	return writeJSON(map[string]any{
		"engine":    "go_tcp_ping",
		"mode":      "ping",
		"target":    target,
		"reachable": len(rtts) > 0,
		"lossPct":   lossPct,
		"minMs":     minMs,
		"avgMs":     avgMs,
		"maxMs":     maxMs,
		"hops":      []any{},
		"rawOutput": strings.TrimSpace(raw.String()),
	})
}

func calcRTTStats(rtts []float64) (minMs, avgMs, maxMs float64) {
	if len(rtts) == 0 {
		return 0, 0, 0
	}
	minMs, maxMs = rtts[0], rtts[0]
	sum := 0.0
	for _, v := range rtts {
		sum += v
		if v < minMs {
			minMs = v
		}
		if v > maxMs {
			maxMs = v
		}
	}
	return round2(minMs), round2(sum / float64(len(rtts))), round2(maxMs)
}

func calcStDev(rtts []float64, avg float64) float64 {
	if len(rtts) < 2 {
		return 0
	}
	sumSq := 0.0
	for _, v := range rtts {
		d := v - avg
		sumSq += d * d
	}
	return round2(math.Sqrt(sumSq / float64(len(rtts))))
}

// probeHopUDP sends one UDP packet with IP_TTL=ttl and reads ICMP Time Exceeded / Port Unreachable
// directly from the Linux socket error queue (IP_RECVERR + MSG_ERRQUEUE) — works WITHOUT root!
func probeHopUDP(dst net.IP, ttl int, dstPort int, timeout time.Duration) (hopIP string, rttMs float64, reached bool, ok bool) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return "", 0, false, false
	}
	defer syscall.Close(fd)

	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, linuxIPRecverr, 1)

	var sa syscall.SockaddrInet4
	sa.Port = dstPort
	copy(sa.Addr[:], dst.To4())

	payload := []byte("WEBOPS-TRACE-PROBE-0123456789")
	t0 := time.Now()
	if err := syscall.Sendto(fd, payload, 0, &sa); err != nil {
		return "", 0, false, false
	}

	deadline := time.Now().Add(timeout)
	dataBuf := make([]byte, 256)
	oobBuf := make([]byte, 512)
	for time.Now().Before(deadline) {
		n, oobn, _, _, rerr := syscall.Recvmsg(fd, dataBuf, oobBuf, linuxMsgErrQueue)
		_ = n
		if rerr == nil && oobn > 0 {
			ms := round2(time.Since(t0).Seconds() * 1000.0)
			if ipStr, icmpType, _, parsed := parseRecverrCmsg(oobBuf[:oobn]); parsed {
				// Type 11 = Time Exceeded (intermediate router), Type 3 = Dest Unreachable (target reached)
				isReached := ipStr == dst.String() || icmpType == 3
				return ipStr, ms, isReached, true
			}
		}
		time.Sleep(8 * time.Millisecond)
	}
	return "", 0, false, false
}

func parseRecverrCmsg(oob []byte) (offenderIP string, icmpType uint8, eeInfo uint32, ok bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return "", 0, 0, false
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == linuxIPRecverr && len(m.Data) >= 16 {
			ee := (*sockExtendedErr)(unsafe.Pointer(&m.Data[0]))
			if ee.Origin == linuxSoEEOriginICMP || ee.Origin == linuxSoEEOriginLoc {
				ipStr := ""
				// Immediately after 16-byte sock_extended_err is struct sockaddr_in (offset 16, IP at bytes 20..24)
				if len(m.Data) >= 24 {
					ip := net.IPv4(m.Data[20], m.Data[21], m.Data[22], m.Data[23])
					if !ip.IsUnspecified() {
						ipStr = ip.String()
					}
				}
				return ipStr, ee.Type, ee.Info, true
			}
		}
	}
	return "", 0, 0, false
}

func runGoTraceOrMTR(target string, dst net.IP, mode string, rounds, maxHops int, useNumeric bool) error {
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-%s to %s (%s), max %d hops, %d probes/hop\n",
		strings.ToUpper(mode), target, dst.String(), maxHops, rounds))

	hops := make([]pathHop, 0, maxHops)
	consecutiveMiss := 0
	reachedDest := false
	dnsCache := map[string]string{}

	lookupHost := func(ip string) string {
		if useNumeric || ip == "" || ip == "*" {
			return ip
		}
		if cached, ok := dnsCache[ip]; ok {
			return cached
		}
		names, err := net.LookupAddr(ip)
		if err == nil && len(names) > 0 {
			h := strings.TrimSuffix(names[0], ".")
			dnsCache[ip] = h
			return h
		}
		dnsCache[ip] = ip
		return ip
	}

	for ttl := 1; ttl <= maxHops; ttl++ {
		var rtts []float64
		hopIP := ""
		hopReached := false
		for r := 0; r < rounds; r++ {
			port := 33434 + ((ttl-1)*rounds + r)
			ip, ms, reached, ok := probeHopUDP(dst, ttl, port, 1200*time.Millisecond)
			if ok {
				rtts = append(rtts, ms)
				if hopIP == "" && ip != "" {
					hopIP = ip
				}
				if reached {
					hopReached = true
				}
			}
		}

		hostLabel := "*"
		if hopIP != "" {
			hostLabel = lookupHost(hopIP)
			consecutiveMiss = 0
		} else {
			consecutiveMiss++
		}

		lossPct := round2(float64(rounds-len(rtts)) * 100.0 / float64(rounds))
		minMs, avgMs, maxMs := calcRTTStats(rtts)
		lastMs := 0.0
		if len(rtts) > 0 {
			lastMs = rtts[len(rtts)-1]
		}
		stdev := calcStDev(rtts, avgMs)

		hops = append(hops, pathHop{
			Hop:     ttl,
			Host:    hostLabel,
			LossPct: lossPct,
			Sent:    rounds,
			LastMs:  lastMs,
			AvgMs:   avgMs,
			BestMs:  minMs,
			WorstMs: maxMs,
			StDevMs: stdev,
		})
		raw.WriteString(fmt.Sprintf("%2d.|-- %-36s %5.1f%%  %2d  %6.2f  %6.2f  %6.2f  %6.2f  %5.2f\n",
			ttl, hostLabel, lossPct, rounds, lastMs, avgMs, minMs, maxMs, stdev))

		if hopReached {
			reachedDest = true
			break
		}
		if consecutiveMiss >= 4 && ttl >= 6 {
			break
		}
	}

	var lossPct, avgMs, minMs, maxMs float64
	if len(hops) > 0 {
		last := hops[len(hops)-1]
		lossPct = last.LossPct
		avgMs = last.AvgMs
		minMs = last.BestMs
		maxMs = last.WorstMs
	}

	return writeJSON(map[string]any{
		"engine":    "go_udp_trace",
		"mode":      mode,
		"target":    target,
		"reachable": reachedDest,
		"lossPct":   lossPct,
		"avgMs":     avgMs,
		"minMs":     minMs,
		"maxMs":     maxMs,
		"hops":      hops,
		"rawOutput": strings.TrimSpace(raw.String()),
	})
}

func runGoPathMTU(target string, dst net.IP) error {
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-PMTU discovery to %s (%s) with IP_PMTUDISC_DO (DF=1)\n", target, dst.String()))

	// Prefer ICMP DF probe; fallback to UDP DF + EMSGSIZE check if ICMP unavailable
	fd, isRaw, err := openICMPSocket()
	if err == nil {
		defer syscall.Close(fd)
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, linuxIPMTUDiscover, linuxIPPMTUDiscDo)
		id := uint16(os.Getpid() & 0xffff)
		seq := uint16(1)

		probeSize := func(payload int) bool {
			seq++
			_, _, perr := icmpEchoOnce(fd, isRaw, dst, id, seq, payload, 1500*time.Millisecond)
			return perr == nil
		}

		lo, hi, best := 548, 1472, 0
		if !probeSize(lo) {
			raw.WriteString(fmt.Sprintf("PROBE payload=%d (MTU=%d): FAILED\n", lo, lo+28))
			return writeJSON(map[string]any{
				"engine":        "go_pmtu",
				"mode":          "mtu",
				"target":        target,
				"reachable":     false,
				"discoveredMtu": 0,
				"hops":          []any{},
				"rawOutput":     strings.TrimSpace(raw.String()),
			})
		}
		best = lo
		raw.WriteString(fmt.Sprintf("PROBE payload=%d (MTU=%d): OK\n", lo, lo+28))

		if probeSize(1472) {
			best = 1472
			raw.WriteString("PROBE payload=1472 (MTU=1500): OK\n")
			if probeSize(8972) {
				best = 8972
				raw.WriteString("PROBE payload=8972 (MTU=9000 Jumbo): OK\n")
			}
		} else {
			raw.WriteString("PROBE payload=1472 (MTU=1500): FRAG_NEEDED\n")
			for hi-lo > 4 {
				mid := (lo + hi) / 2
				if probeSize(mid) {
					best = mid
					lo = mid
					raw.WriteString(fmt.Sprintf("PROBE payload=%d (MTU=%d): OK\n", mid, mid+28))
				} else {
					hi = mid
					raw.WriteString(fmt.Sprintf("PROBE payload=%d (MTU=%d): FRAG_NEEDED\n", mid, mid+28))
				}
			}
		}
		mtu := best + 28
		raw.WriteString(fmt.Sprintf("DISCOVERED PATH MTU = %d bytes\n", mtu))
		return writeJSON(map[string]any{
			"engine":        "go_pmtu",
			"mode":          "mtu",
			"target":        target,
			"reachable":     mtu > 0,
			"discoveredMtu": mtu,
			"hops":          []any{},
			"rawOutput":     strings.TrimSpace(raw.String()),
		})
	}

	// Unprivileged UDP DF fallback (detects local/path EMSGSIZE via IP_PMTUDISC_DO + IP_RECVERR)
	ufd, uerr := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if uerr != nil {
		return writeJSON(map[string]any{
			"engine":    "go_pmtu",
			"mode":      "mtu",
			"target":    target,
			"reachable": false,
			"error":     uerr.Error(),
		})
	}
	defer syscall.Close(ufd)
	_ = syscall.SetsockoptInt(ufd, syscall.IPPROTO_IP, linuxIPMTUDiscover, linuxIPPMTUDiscDo)
	_ = syscall.SetsockoptInt(ufd, syscall.IPPROTO_IP, linuxIPRecverr, 1)

	var sa syscall.SockaddrInet4
	sa.Port = 33434
	copy(sa.Addr[:], dst.To4())

	best := 548
	for _, payload := range []int{548, 1252, 1372, 1422, 1472} {
		buf := make([]byte, payload)
		if serr := syscall.Sendto(ufd, buf, 0, &sa); serr != nil {
			raw.WriteString(fmt.Sprintf("UDP DF payload=%d (MTU=%d): %v\n", payload, payload+28, serr))
			break
		}
		time.Sleep(150 * time.Millisecond)
		oob := make([]byte, 512)
		data := make([]byte, 64)
		_, oobn, _, _, rerr := syscall.Recvmsg(ufd, data, oob, linuxMsgErrQueue)
		if rerr == nil && oobn > 0 {
			_, itype, info, ok := parseRecverrCmsg(oob[:oobn])
			if ok && itype == 3 && info > 0 {
				raw.WriteString(fmt.Sprintf("ICMP Frag Needed reported next-hop MTU=%d\n", info))
				return writeJSON(map[string]any{
					"engine":        "go_pmtu_udp",
					"mode":          "mtu",
					"target":        target,
					"reachable":     true,
					"discoveredMtu": int(info),
					"hops":          []any{},
					"rawOutput":     strings.TrimSpace(raw.String()),
				})
			}
		}
		best = payload
		raw.WriteString(fmt.Sprintf("UDP DF payload=%d (MTU=%d): sent OK\n", payload, payload+28))
	}
	return writeJSON(map[string]any{
		"engine":        "go_pmtu_udp",
		"mode":          "mtu",
		"target":        target,
		"reachable":     true,
		"discoveredMtu": best + 28,
		"hops":          []any{},
		"rawOutput":     strings.TrimSpace(raw.String()),
	})
}
