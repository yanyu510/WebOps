package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

type dnsProbeCfg struct {
	Domain     string `json:"domain"`
	RecordType string `json:"recordType"`
	Server     string `json:"server"`
	UseTCP     bool   `json:"useTcp"`
	Trace      bool   `json:"trace"`
}

var dnsQTypes = map[string]uint16{
	"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
	"MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "ANY": 255,
}

var dnsRTypeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
	15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

var dnsRCodes = map[uint16]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}

func runDNSProbe() error {
	var cfg dnsProbeCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	domain := strings.TrimSuffix(strings.TrimSpace(cfg.Domain), ".")
	qtypeStr := strings.ToUpper(strings.TrimSpace(cfg.RecordType))
	if qtypeStr == "" {
		qtypeStr = "A"
	}
	qtype, ok := dnsQTypes[qtypeStr]
	if !ok {
		qtype = 1
		qtypeStr = "A"
	}

	if cfg.Trace {
		return runGoDNSTrace(domain, qtypeStr, qtype, cfg.UseTCP)
	}

	server := strings.TrimSpace(cfg.Server)
	if server == "" {
		server = firstResolvNameserver()
	}
	if server == "" {
		server = "8.8.8.8"
	}

	var txidBuf [2]byte
	_, _ = rand.Read(txidBuf[:])
	txid := binary.BigEndian.Uint16(txidBuf[:])
	if txid == 0 {
		txid = 0x1234
	}

	pkt := buildDNSQuery(txid, domain, qtype)
	addr := net.JoinHostPort(server, "53")

	t0 := time.Now()
	var resp []byte
	var err error
	if cfg.UseTCP {
		resp, err = queryDNSTCP(addr, pkt, 5*time.Second)
	} else {
		resp, err = queryDNSUDP(addr, pkt, 5*time.Second)
	}
	latencyMs := round2(time.Since(t0).Seconds() * 1000)

	if err != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"domain":    domain,
			"type":      qtypeStr,
			"server":    server,
			"status":    "ERROR",
			"latencyMs": latencyMs,
			"records":   []any{},
			"error":     err.Error(),
		})
	}

	rcode, records, perr := parseDNSResponse(resp)
	if perr != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"domain":    domain,
			"type":      qtypeStr,
			"server":    server,
			"status":    "PARSE_ERROR",
			"latencyMs": latencyMs,
			"records":   []any{},
			"error":     perr.Error(),
		})
	}

	var raw strings.Builder
	proto := "UDP"
	if cfg.UseTCP {
		proto = "TCP"
	}
	raw.WriteString(fmt.Sprintf(";; Go RFC1035 DNS Query (%s) -> @%s (%s %s)\n", proto, server, qtypeStr, domain))
	raw.WriteString(fmt.Sprintf(";; status: %s, time: %.2f ms, answers: %d\n", rcode, latencyMs, len(records)))
	for _, r := range records {
		raw.WriteString(fmt.Sprintf("%s\t%d\t%s\t%s\t%s\n", r["name"], r["ttl"], r["class"], r["type"], r["value"]))
	}

	return writeJSON(map[string]any{
		"engine":    "go_helper",
		"domain":    domain,
		"type":      qtypeStr,
		"server":    server,
		"status":    rcode,
		"latencyMs": latencyMs,
		"records":   records,
		"rawOutput": strings.TrimSpace(raw.String()),
	})
}

func firstResolvNameserver() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "nameserver") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				return f[1]
			}
		}
	}
	return ""
}

func buildDNSQuery(txid uint16, domain string, qtype uint16) []byte {
	return buildDNSQueryFlags(txid, domain, qtype, 0x0100)
}

func buildDNSQueryFlags(txid uint16, domain string, qtype uint16, flags uint16) []byte {
	out := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(out[0:2], txid)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
	for _, lbl := range strings.Split(domain, ".") {
		if lbl == "" {
			continue
		}
		if len(lbl) > 63 {
			lbl = lbl[:63]
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	out = append(out, tail[:]...)
	return out
}

func runGoDNSTrace(domain, qtypeStr string, qtype uint16, useTCP bool) error {
	// Iterative RFC1035 trace starting from root servers (zero dig dependency)
	curServers := []string{"198.41.0.4", "199.9.14.201", "192.33.4.12"} // a/b/c.root-servers.net
	var traceLog strings.Builder
	traceLog.WriteString(fmt.Sprintf(";; Go RFC1035 Iterative DNS Trace for %s (%s)\n", domain, qtypeStr))

	t0 := time.Now()
	var finalRcode string
	var finalRecords []map[string]any
	lastServer := curServers[0]

	for hop := 1; hop <= 10; hop++ {
		var resp []byte
		var qerr error
		queriedSrv := ""
		var txidBuf [2]byte
		_, _ = rand.Read(txidBuf[:])
		txid := binary.BigEndian.Uint16(txidBuf[:])
		if txid == 0 {
			txid = uint16(0x2000 + hop)
		}
		pkt := buildDNSQueryFlags(txid, domain, qtype, 0x0000) // RD=0 iterative

		for _, srv := range curServers {
			addr := net.JoinHostPort(srv, "53")
			if useTCP {
				resp, qerr = queryDNSTCP(addr, pkt, 3*time.Second)
			} else {
				resp, qerr = queryDNSUDP(addr, pkt, 3*time.Second)
			}
			if qerr == nil {
				queriedSrv = srv
				lastServer = srv
				break
			}
		}
		if queriedSrv == "" {
			traceLog.WriteString(fmt.Sprintf(";; Hop %d: all servers unreachable (%v)\n", hop, qerr))
			break
		}

		rcode, ans, authNS, glueIPs, perr := parseDNSResponseFull(resp)
		if perr != nil {
			traceLog.WriteString(fmt.Sprintf(";; Hop %d @%s: parse error: %v\n", hop, queriedSrv, perr))
			break
		}
		finalRcode = rcode
		traceLog.WriteString(fmt.Sprintf(";; Hop %d @%s -> status=%s answers=%d ns=%d\n", hop, queriedSrv, rcode, len(ans), len(authNS)))
		for _, r := range ans {
			traceLog.WriteString(fmt.Sprintf("  ANS  %s\t%d\tIN\t%s\t%s\n", r["name"], r["ttl"], r["type"], r["value"]))
		}
		if len(ans) > 0 || rcode == "NXDOMAIN" || rcode == "REFUSED" {
			finalRecords = ans
			break
		}
		for _, ns := range authNS {
			traceLog.WriteString(fmt.Sprintf("  NS   %s\n", ns))
		}
		var nextServers []string
		for _, ns := range authNS {
			if ip, ok := glueIPs[strings.ToLower(ns)]; ok {
				nextServers = append(nextServers, ip)
			}
		}
		// Resolve first NS hostname if no glue record was included
		if len(nextServers) == 0 && len(authNS) > 0 {
			if ips, err := net.LookupIP(authNS[0]); err == nil {
				for _, ip := range ips {
					if v4 := ip.To4(); v4 != nil {
						nextServers = append(nextServers, v4.String())
						break
					}
				}
			}
		}
		if len(nextServers) == 0 {
			break
		}
		curServers = nextServers
	}

	if finalRecords == nil {
		finalRecords = []map[string]any{}
	}
	if finalRcode == "" {
		finalRcode = "TIMEOUT"
	}
	return writeJSON(map[string]any{
		"engine":    "go_helper",
		"domain":    domain,
		"type":      qtypeStr,
		"server":    lastServer,
		"status":    finalRcode,
		"latencyMs": round2(time.Since(t0).Seconds() * 1000),
		"records":   finalRecords,
		"rawOutput": strings.TrimSpace(traceLog.String()),
	})
}

func parseDNSResponseFull(resp []byte) (string, []map[string]any, []string, map[string]string, error) {
	if len(resp) < 12 {
		return "", nil, nil, nil, fmt.Errorf("truncated DNS response")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	nsCount := int(binary.BigEndian.Uint16(resp[8:10]))
	arCount := int(binary.BigEndian.Uint16(resp[10:12]))
	rcodeVal := flags & 0x0f
	rcode, ok := dnsRCodes[rcodeVal]
	if !ok {
		rcode = fmt.Sprintf("RCODE-%d", rcodeVal)
	}

	pos := 12
	for i := 0; i < qd && pos < len(resp); i++ {
		_, pos = readDNSName(resp, pos, 0)
		pos += 4
	}

	readRR := func() (name string, rt uint16, ttl uint32, val string, ok bool) {
		if pos >= len(resp) {
			return "", 0, 0, "", false
		}
		name, pos = readDNSName(resp, pos, 0)
		if pos+10 > len(resp) {
			return "", 0, 0, "", false
		}
		rt = binary.BigEndian.Uint16(resp[pos : pos+2])
		ttl = binary.BigEndian.Uint32(resp[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(resp) {
			return "", 0, 0, "", false
		}
		rd := resp[pos : pos+rdlen]
		val = hex.EncodeToString(rd)
		switch {
		case rt == 1 && rdlen == 4:
			val = net.IP(rd).String()
		case rt == 28 && rdlen == 16:
			val = net.IP(rd).String()
		case rt == 2 || rt == 5 || rt == 12:
			val, _ = readDNSName(resp, pos, 0)
		case rt == 15 && rdlen > 2:
			pref := binary.BigEndian.Uint16(rd[0:2])
			mx, _ := readDNSName(resp, pos+2, 0)
			val = fmt.Sprintf("%d %s", pref, mx)
		case rt == 16:
			var txts []string
			for p := 0; p < rdlen; {
				tl := int(rd[p])
				p++
				if p+tl > rdlen {
					break
				}
				txts = append(txts, string(rd[p:p+tl]))
				p += tl
			}
			val = strings.Join(txts, " ")
		case rt == 33 && rdlen > 6:
			pr := binary.BigEndian.Uint16(rd[0:2])
			wt := binary.BigEndian.Uint16(rd[2:4])
			pt := binary.BigEndian.Uint16(rd[4:6])
			tg, _ := readDNSName(resp, pos+6, 0)
			val = fmt.Sprintf("%d %d %d %s", pr, wt, pt, tg)
		}
		pos += rdlen
		return name, rt, ttl, val, true
	}

	answers := make([]map[string]any, 0, an)
	for i := 0; i < an; i++ {
		name, rt, ttl, val, ok := readRR()
		if !ok {
			break
		}
		rtName, known := dnsRTypeNames[rt]
		if !known {
			rtName = fmt.Sprintf("TYPE%d", rt)
		}
		answers = append(answers, map[string]any{
			"name":  name,
			"ttl":   int(ttl),
			"class": "IN",
			"type":  rtName,
			"value": val,
		})
	}
	var authNS []string
	for i := 0; i < nsCount; i++ {
		_, rt, _, val, ok := readRR()
		if !ok {
			break
		}
		if rt == 2 && val != "" {
			authNS = append(authNS, val)
		}
	}
	glue := make(map[string]string)
	for i := 0; i < arCount; i++ {
		name, rt, _, val, ok := readRR()
		if !ok {
			break
		}
		if rt == 1 && name != "" && val != "" {
			glue[strings.ToLower(name)] = val
		}
	}
	return rcode, answers, authNS, glue, nil
}

func queryDNSUDP(addr string, pkt []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func queryDNSTCP(addr string, pkt []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := conn.Write(append(hdr[:], pkt...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(hdr[:]))
	if rlen == 0 || rlen > 65535 {
		return nil, fmt.Errorf("invalid DNS TCP response length: %d", rlen)
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func readDNSName(buf []byte, pos int, depth int) (string, int) {
	if depth > 12 {
		return "", pos
	}
	var labels []string
	orig := -1
	for pos < len(buf) {
		l := int(buf[pos])
		if l == 0 {
			pos++
			if orig < 0 {
				orig = pos
			}
			break
		}
		if (l & 0xc0) == 0xc0 {
			if pos+1 >= len(buf) {
				break
			}
			ptr := ((l & 0x3f) << 8) | int(buf[pos+1])
			if orig < 0 {
				orig = pos + 2
			}
			sub, _ := readDNSName(buf, ptr, depth+1)
			if sub != "" {
				labels = append(labels, sub)
			}
			return strings.Join(labels, "."), orig
		}
		pos++
		if pos+l > len(buf) {
			break
		}
		labels = append(labels, string(buf[pos:pos+l]))
		pos += l
	}
	if orig >= 0 {
		return strings.Join(labels, "."), orig
	}
	return strings.Join(labels, "."), pos
}

func parseDNSResponse(resp []byte) (string, []map[string]any, error) {
	if len(resp) < 12 {
		return "", nil, fmt.Errorf("truncated DNS response (%d bytes)", len(resp))
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	rcodeVal := flags & 0x0f
	rcode, ok := dnsRCodes[rcodeVal]
	if !ok {
		rcode = fmt.Sprintf("RCODE-%d", rcodeVal)
	}

	pos := 12
	for i := 0; i < qd && pos < len(resp); i++ {
		_, pos = readDNSName(resp, pos, 0)
		pos += 4
	}

	records := make([]map[string]any, 0, an)
	for i := 0; i < an && pos < len(resp); i++ {
		var name string
		name, pos = readDNSName(resp, pos, 0)
		if pos+10 > len(resp) {
			break
		}
		rt := binary.BigEndian.Uint16(resp[pos : pos+2])
		ttl := binary.BigEndian.Uint32(resp[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(resp) {
			break
		}
		rd := resp[pos : pos+rdlen]
		val := hex.EncodeToString(rd)
		switch {
		case rt == 1 && rdlen == 4:
			val = net.IP(rd).String()
		case rt == 28 && rdlen == 16:
			val = net.IP(rd).String()
		case rt == 2 || rt == 5 || rt == 12:
			val, _ = readDNSName(resp, pos, 0)
		case rt == 15 && rdlen > 2:
			pref := binary.BigEndian.Uint16(rd[0:2])
			mx, _ := readDNSName(resp, pos+2, 0)
			val = fmt.Sprintf("%d %s", pref, mx)
		case rt == 16:
			var txts []string
			for p := 0; p < rdlen; {
				tl := int(rd[p])
				p++
				if p+tl > rdlen {
					break
				}
				txts = append(txts, string(rd[p:p+tl]))
				p += tl
			}
			val = strings.Join(txts, " ")
		case rt == 33 && rdlen > 6:
			pr := binary.BigEndian.Uint16(rd[0:2])
			wt := binary.BigEndian.Uint16(rd[2:4])
			pt := binary.BigEndian.Uint16(rd[4:6])
			tg, _ := readDNSName(resp, pos+6, 0)
			val = fmt.Sprintf("%d %d %d %s", pr, wt, pt, tg)
		case rt == 6:
			mname, np := readDNSName(resp, pos, 0)
			rname, np := readDNSName(resp, np, 0)
			if np+20 <= pos+rdlen {
				serial := binary.BigEndian.Uint32(resp[np : np+4])
				val = fmt.Sprintf("%s %s (serial=%d)", mname, rname, serial)
			} else {
				val = mname + " " + rname
			}
		}
		pos += rdlen
		rtName, ok := dnsRTypeNames[rt]
		if !ok {
			rtName = fmt.Sprintf("TYPE%d", rt)
		}
		records = append(records, map[string]any{
			"name":  name,
			"ttl":   int(ttl),
			"class": "IN",
			"type":  rtName,
			"value": val,
		})
	}
	return rcode, records, nil
}
