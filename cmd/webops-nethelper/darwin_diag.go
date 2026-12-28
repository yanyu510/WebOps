//go:build darwin

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ---- macOS Socket Inspector (native `netstat -anv -p tcp/udp` with process:pid) ----

type helperSocketEntry struct {
	Protocol   string `json:"protocol"`
	State      string `json:"state"`
	LocalAddr  string `json:"localAddr"`
	LocalPort  int    `json:"localPort"`
	RemoteAddr string `json:"remoteAddr"`
	RemotePort int    `json:"remotePort"`
	RecvQ      int    `json:"recvQ"`
	SendQ      int    `json:"sendQ"`
	PID        int    `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
	Retrans    int    `json:"retrans,omitempty"`
}

func runSocketsInspect() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var combined strings.Builder
	var lastErr error
	for _, proto := range []string{"tcp", "udp"} {
		out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-anv", "-p", proto).Output()
		if err != nil || len(out) == 0 {
			if err != nil {
				lastErr = err
			}
			out, err = exec.CommandContext(ctx, "netstat", "-anv", "-p", proto).Output()
			if err != nil {
				lastErr = err
			}
		}
		if len(out) == 0 {
			out, _ = exec.CommandContext(ctx, "/usr/sbin/netstat", "-an", "-p", proto).Output()
		}
		if len(out) > 0 {
			combined.Write(out)
			combined.WriteByte('\n')
		}
	}
	if combined.Len() == 0 && lastErr != nil {
		return fmt.Errorf("netstat failed: %w", lastErr)
	}

	sockets := parseDarwinNetstatV(combined.String())
	if sockets == nil {
		sockets = []helperSocketEntry{}
	}
	stateCounts := make(map[string]int)
	for _, s := range sockets {
		st := s.State
		if st == "" {
			st = "UNKNOWN"
		}
		stateCounts[st]++
	}
	return writeJSON(map[string]any{
		"engine":      "go_helper",
		"stateCounts": stateCounts,
		"total":       len(sockets),
		"sockets":     sockets,
	})
}

var darwinProcPIDRe = regexp.MustCompile(`(.+):(\d+)$`)

func parseDarwinNetstatV(raw string) []helperSocketEntry {
	var out []helperSocketEntry
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		proto := strings.ToLower(f[0])
		isTCP := strings.HasPrefix(proto, "tcp")
		isUDP := strings.HasPrefix(proto, "udp")
		if !isTCP && !isUDP {
			continue
		}
		recvQ, _ := strconv.Atoi(f[1])
		sendQ, _ := strconv.Atoi(f[2])
		lAddr, lPort := splitDarwinAddrPort(f[3])
		rAddr, rPort := splitDarwinAddrPort(f[4])

		state := "UNCONN"
		procStart := 9
		if isTCP {
			if len(f) >= 6 {
				state = normalizeDarwinTCPState(f[5])
			} else {
				state = "UNKNOWN"
			}
			procStart = 10
		}

		// macOS `netstat -anv` ends with 8 numeric/hex columns after `process:pid`
		// (state_hex options gencnt flags flags1 usecnt rtncnt fltrs), while `process` may contain spaces.
		var pid int
		var proc string
		if len(f) >= procStart+9 {
			procToken := strings.Join(f[procStart:len(f)-8], " ")
			if m := darwinProcPIDRe.FindStringSubmatch(procToken); len(m) == 3 {
				proc = strings.TrimSpace(m[1])
				pid, _ = strconv.Atoi(m[2])
			}
		} else {
			// Fallback: scan remaining fields for `<name>:<pid>`
			for i := procStart; i < len(f); i++ {
				if m := darwinProcPIDRe.FindStringSubmatch(f[i]); len(m) == 3 {
					proc = strings.TrimSpace(m[1])
					pid, _ = strconv.Atoi(m[2])
					break
				}
			}
		}

		normProto := "tcp"
		if strings.HasPrefix(proto, "tcp6") {
			normProto = "tcp6"
		} else if strings.HasPrefix(proto, "udp6") {
			normProto = "udp6"
		} else if isUDP {
			normProto = "udp"
		}

		out = append(out, helperSocketEntry{
			Protocol:   normProto,
			State:      state,
			LocalAddr:  lAddr,
			LocalPort:  lPort,
			RemoteAddr: rAddr,
			RemotePort: rPort,
			RecvQ:      recvQ,
			SendQ:      sendQ,
			PID:        pid,
			Process:    proc,
		})
		if len(out) >= 4000 {
			break
		}
	}
	return out
}

func splitDarwinAddrPort(tok string) (string, int) {
	tok = strings.TrimSpace(tok)
	if tok == "*.*" || tok == "*" {
		return "*", 0
	}
	idx := strings.LastIndexByte(tok, '.')
	if idx < 0 {
		return tok, 0
	}
	host := tok[:idx]
	portStr := tok[idx+1:]
	if portStr == "*" {
		return host, 0
	}
	p, _ := strconv.Atoi(portStr)
	return host, p
}

func normalizeDarwinTCPState(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	switch s {
	case "ESTABLISHED":
		return "ESTABLISHED"
	case "LISTEN":
		return "LISTEN"
	case "TIME_WAIT":
		return "TIME-WAIT"
	case "CLOSE_WAIT":
		return "CLOSE-WAIT"
	case "SYN_SENT":
		return "SYN-SENT"
	case "SYN_RCVD", "SYN_RECV":
		return "SYN-RECV"
	case "FIN_WAIT_1", "FIN_WAIT1":
		return "FIN-WAIT-1"
	case "FIN_WAIT_2", "FIN_WAIT2":
		return "FIN-WAIT-2"
	case "LAST_ACK":
		return "LAST-ACK"
	case "CLOSED":
		return "CLOSE"
	default:
		return s
	}
}

// ---- macOS Path Diagnostics: Ping / Traceroute / MTR / Path MTU Discovery ----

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
		return runDarwinGoPing(cfg.Target, dstIP, count)
	case "traceroute":
		return runDarwinTraceroute(cfg.Target, dstIP, "traceroute", 3, maxHops, cfg.UseNumeric)
	case "mtr":
		return runDarwinTraceroute(cfg.Target, dstIP, "mtr", count, maxHops, cfg.UseNumeric)
	case "mtu":
		return runDarwinPathMTU(cfg.Target, dstIP)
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

func openDarwinICMPSocket() (fd int, err error) {
	// Unprivileged SOCK_DGRAM ICMP works natively on macOS without root!
	fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err == nil {
		return fd, nil
	}
	fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err == nil {
		return fd, nil
	}
	return -1, err
}

func darwinICMPEchoOnce(fd int, dst net.IP, id, seq uint16, payloadLen int, timeout time.Duration) (float64, int, error) {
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
		tv := syscall.Timeval{Sec: int64(rem / time.Second), Usec: int32((rem % time.Second) / time.Microsecond)}
		if tv.Sec == 0 && tv.Usec < 10000 {
			tv.Usec = 10000
		}
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, rerr := syscall.Recvfrom(fd, buf, 0)
		if rerr != nil {
			return 0, 0, rerr
		}
		// macOS includes the IPv4 header on both SOCK_DGRAM and SOCK_RAW ICMP sockets
		off := 0
		ttl := 64
		if n >= 28 && (buf[0]>>4) == 4 {
			ihl := int(buf[0]&0x0f) * 4
			if ihl >= 20 && n >= ihl+8 {
				ttl = int(buf[8])
				off = ihl
			}
		}
		if n-off < 8 {
			continue
		}
		if buf[off] != 0 { // not Echo Reply
			continue
		}
		rSeq := binary.BigEndian.Uint16(buf[off+6 : off+8])
		if rSeq == seq {
			return round2(time.Since(t0).Seconds() * 1000.0), ttl, nil
		}
	}
	return 0, 0, fmt.Errorf("timeout")
}

func runDarwinGoPing(target string, dst net.IP, count int) error {
	fd, err := openDarwinICMPSocket()
	if err != nil {
		return runDarwinTCPPingFallback(target, dst, count, err)
	}
	defer syscall.Close(fd)

	id := uint16(os.Getpid() & 0xffff)
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-PING %s (%s) 56(84) bytes of data.\n", target, dst.String()))

	var rtts []float64
	for seq := 1; seq <= count; seq++ {
		ms, ttl, perr := darwinICMPEchoOnce(fd, dst, id, uint16(seq), 56, 2*time.Second)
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

func runDarwinTCPPingFallback(target string, dst net.IP, count int, icmpErr error) error {
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("GO-TCP-PING %s (%s) [ICMP unavailable: %v]\n", target, dst.String(), icmpErr))
	ports := []int{443, 80, 22}
	var rtts []float64
	for i := 1; i <= count; i++ {
		ok := false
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

func runDarwinTraceroute(target string, dst net.IP, mode string, rounds, maxHops int, useNumeric bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	args := []string{"-m", strconv.Itoa(maxHops), "-q", strconv.Itoa(rounds), "-w", "2"}
	if useNumeric {
		args = append(args, "-n")
	}
	args = append(args, dst.String())

	bin := "/usr/sbin/traceroute"
	if _, err := os.Stat(bin); err != nil {
		bin = "traceroute"
	}
	outBytes, _ := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	rawOut := strings.TrimSpace(string(outBytes))
	hops := parseDarwinTraceroute(rawOut, rounds)

	var lossPct, avgMs, minMs, maxMs float64
	reached := false
	if len(hops) > 0 {
		last := hops[len(hops)-1]
		lossPct = last.LossPct
		avgMs = last.AvgMs
		minMs = last.BestMs
		maxMs = last.WorstMs
		reached = last.Host != "*" && last.LossPct < 100.0
	}

	return writeJSON(map[string]any{
		"engine":    "darwin_traceroute",
		"mode":      mode,
		"target":    target,
		"reachable": reached,
		"lossPct":   lossPct,
		"avgMs":     avgMs,
		"minMs":     minMs,
		"maxMs":     maxMs,
		"hops":      hops,
		"rawOutput": rawOut,
	})
}

func parseDarwinTraceroute(raw string, rounds int) []pathHop {
	if rounds <= 0 {
		rounds = 3
	}
	var hops []pathHop
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		hopNum, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		host := f[1]
		var rtts []float64
		for i := 1; i < len(f)-1; i++ {
			if f[i+1] == "ms" {
				if v, e := strconv.ParseFloat(f[i], 64); e == nil {
					rtts = append(rtts, v)
				}
			}
		}
		minMs, avgMs, maxMs := calcRTTStats(rtts)
		lastMs := 0.0
		if len(rtts) > 0 {
			lastMs = rtts[len(rtts)-1]
		}
		sent := rounds
		if len(rtts) > sent {
			sent = len(rtts)
		}
		lossPct := round2(float64(sent-len(rtts)) * 100.0 / float64(sent))
		hops = append(hops, pathHop{
			Hop:     hopNum,
			Host:    host,
			LossPct: lossPct,
			Sent:    sent,
			LastMs:  lastMs,
			AvgMs:   avgMs,
			BestMs:  minMs,
			WorstMs: maxMs,
			StDevMs: calcStDev(rtts, avgMs),
		})
	}
	return hops
}

func runDarwinPathMTU(target string, dst net.IP) error {
	var raw strings.Builder
	raw.WriteString(fmt.Sprintf("DARWIN-PMTU discovery to %s (%s) with ping -D (DF=1)\n", target, dst.String()))

	pingBin := "/sbin/ping"
	if _, err := os.Stat(pingBin); err != nil {
		pingBin = "ping"
	}

	probeSize := func(payload int) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// macOS ping: -D sets Don't Fragment, -W is timeout in milliseconds
		cmd := exec.CommandContext(ctx, pingBin, "-D", "-c", "1", "-W", "1500", "-s", strconv.Itoa(payload), dst.String())
		return cmd.Run() == nil
	}

	lo, hi, best := 548, 1472, 0
	if !probeSize(lo) {
		raw.WriteString(fmt.Sprintf("PROBE payload=%d (MTU=%d): FAILED\n", lo, lo+28))
		return writeJSON(map[string]any{
			"engine":        "darwin_pmtu",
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
		"engine":        "darwin_pmtu",
		"mode":          "mtu",
		"target":        target,
		"reachable":     mtu > 0,
		"discoveredMtu": mtu,
		"hops":          []any{},
		"rawOutput":     strings.TrimSpace(raw.String()),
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
