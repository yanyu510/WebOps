package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type rawProbeCfg struct {
	Protocol     string `json:"protocol"` // tcp | udp | ws
	Target       string `json:"target"`
	Port         int    `json:"port"`
	PayloadB64   string `json:"payloadB64"`
	TimeoutMs    int    `json:"timeoutMs"`
	MaxReadBytes int    `json:"maxReadBytes"`
	UseTLS       bool   `json:"useTls"`
	InsecureTLS  bool   `json:"insecureTls"`
}

func runRawProbe() error {
	var cfg rawProbeCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	payload, _ := base64.StdEncoding.DecodeString(cfg.PayloadB64)
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = 3 * time.Second
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	maxRead := cfg.MaxReadBytes
	if maxRead < 1024 {
		maxRead = 65536
	}
	if maxRead > 262144 {
		maxRead = 262144
	}

	t0 := time.Now()
	if proto == "ws" {
		return runWSProbe(&cfg, payload, timeout, maxRead, t0)
	}

	addr := net.JoinHostPort(cfg.Target, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if proto == "udp" {
		conn, err = dialer.Dial("udp", addr)
	} else if cfg.UseTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         cfg.Target,
			InsecureSkipVerify: cfg.InsecureTLS,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"protocol":  proto,
			"connected": false,
			"totalMs":   round2(time.Since(t0).Seconds() * 1000),
			"error":     err.Error(),
		})
	}
	defer conn.Close()

	connMs := round2(time.Since(t0).Seconds() * 1000)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return writeJSON(map[string]any{
				"engine":    "go_helper",
				"protocol":  proto,
				"connected": true,
				"connectMs": connMs,
				"totalMs":   round2(time.Since(t0).Seconds() * 1000),
				"error":     err.Error(),
			})
		}
	}

	var resp []byte
	buf := make([]byte, 16384)
	if proto == "udp" {
		n, _ := conn.Read(buf)
		if n > 0 {
			if n > maxRead {
				n = maxRead
			}
			resp = append(resp, buf[:n]...)
		}
	} else {
		for len(resp) < maxRead {
			n, rerr := conn.Read(buf)
			if n > 0 {
				take := n
				if len(resp)+take > maxRead {
					take = maxRead - len(resp)
				}
				resp = append(resp, buf[:take]...)
				_ = conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
			}
			if rerr != nil {
				break
			}
		}
	}

	return writeJSON(map[string]any{
		"engine":       "go_helper",
		"protocol":     proto,
		"connected":    true,
		"connectMs":    connMs,
		"totalMs":      round2(time.Since(t0).Seconds() * 1000),
		"bytesSent":    len(payload),
		"bytesRecv":    len(resp),
		"responseText": string(resp),
		"responseHex":  hex.EncodeToString(resp),
	})
}

func runWSProbe(cfg *rawProbeCfg, payload []byte, timeout time.Duration, maxRead int, t0 time.Time) error {
	u, err := url.Parse(cfg.Target)
	if err != nil {
		return writeJSON(map[string]any{"engine": "go_helper", "protocol": "ws", "connected": false, "error": err.Error()})
	}
	isWSS := strings.EqualFold(u.Scheme, "wss")
	host := u.Hostname()
	if host == "" {
		host = cfg.Target
	}
	port := u.Port()
	if port == "" {
		if isWSS {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, port)
	var conn net.Conn
	if isWSS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureTLS,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"protocol":  "ws",
			"connected": false,
			"totalMs":   round2(time.Since(t0).Seconds() * 1000),
			"error":     err.Error(),
		})
	}
	defer conn.Close()

	connMs := round2(time.Since(t0).Seconds() * 1000)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	netloc := u.Host
	if netloc == "" {
		netloc = host
	}
	hs := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, netloc, wsKey)
	if _, err := conn.Write([]byte(hs)); err != nil {
		return writeJSON(map[string]any{"engine": "go_helper", "protocol": "ws", "connected": false, "error": err.Error()})
	}

	br := bufio.NewReader(conn)
	var hsResp strings.Builder
	for {
		ln, rerr := br.ReadString('\n')
		hsResp.WriteString(ln)
		if rerr != nil || ln == "\r\n" || ln == "\n" {
			break
		}
	}
	hsStr := hsResp.String()
	upgraded := strings.Contains(hsStr, " 101 ")
	var wsResp []byte
	if upgraded && len(payload) > 0 {
		// Send masked RFC 6455 text frame
		var mask [4]byte
		_, _ = rand.Read(mask[:])
		var frame []byte
		frame = append(frame, 0x81)
		plen := len(payload)
		switch {
		case plen < 126:
			frame = append(frame, byte(0x80|plen))
		case plen < 65536:
			frame = append(frame, 0x80|126, byte(plen>>8), byte(plen))
		default:
			var lb [8]byte
			binary.BigEndian.PutUint64(lb[:], uint64(plen))
			frame = append(frame, 0x80|127)
			frame = append(frame, lb[:]...)
		}
		frame = append(frame, mask[:]...)
		for i, b := range payload {
			frame = append(frame, b^mask[i%4])
		}
		_, _ = conn.Write(frame)
		_ = conn.SetReadDeadline(time.Now().Add(minDuration(2*time.Second, timeout)))
		tmp := make([]byte, minInt(maxRead, 16384))
		if n, _ := br.Read(tmp); n > 0 {
			wsResp = append(wsResp, decodeWSFrame(tmp[:n])...)
		}
	}

	combined := []byte(hsStr)
	if len(wsResp) > 0 {
		combined = append(combined, '\n')
		combined = append(combined, wsResp...)
	}
	return writeJSON(map[string]any{
		"engine":       "go_helper",
		"protocol":     "ws",
		"connected":    upgraded,
		"connectMs":    connMs,
		"totalMs":      round2(time.Since(t0).Seconds() * 1000),
		"bytesSent":    len(payload),
		"bytesRecv":    len(combined),
		"responseText": string(combined),
		"responseHex":  hex.EncodeToString(combined),
	})
}

func decodeWSFrame(raw []byte) []byte {
	if len(raw) < 2 {
		return raw
	}
	plen := int(raw[1] & 0x7f)
	off := 2
	if plen == 126 && len(raw) >= 4 {
		plen = int(binary.BigEndian.Uint16(raw[2:4]))
		off = 4
	} else if plen == 127 && len(raw) >= 10 {
		plen = int(binary.BigEndian.Uint64(raw[2:10]))
		off = 10
	}
	if off+plen <= len(raw) {
		return raw[off : off+plen]
	}
	return raw
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---- Concurrent Port Scanner ----

type portScanCfg struct {
	Target      string `json:"target"`
	Protocol    string `json:"protocol"`
	Ports       []int  `json:"ports"`
	TimeoutMs   int    `json:"timeoutMs"`
	GrabBanner  bool   `json:"grabBanner"`
	Concurrency int    `json:"concurrency"`
}

var commonPortServices = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
	465: "SMTPS", 554: "RTSP", 587: "SMTP", 993: "IMAPS", 1935: "RTMP",
	3306: "MySQL", 5060: "SIP", 5061: "SIP-TLS", 5432: "PostgreSQL",
	5672: "RabbitMQ", 6379: "Redis", 6443: "Kubernetes API", 8080: "HTTP-Alt",
	8443: "HTTPS-Alt", 9000: "ClickHouse/PHP", 9092: "Kafka", 9200: "Elasticsearch",
	11211: "Memcached", 27017: "MongoDB",
}

func runPortScan() error {
	var cfg portScanCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto != "udp" {
		proto = "tcp"
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}
	workers := cfg.Concurrency
	if workers < 1 {
		workers = 32
	}
	if workers > 64 {
		workers = 64
	}

	type scanEntry struct {
		Port      int     `json:"port"`
		Protocol  string  `json:"protocol"`
		Open      bool    `json:"open"`
		Status    string  `json:"status"`
		LatencyMs float64 `json:"latencyMs"`
		Service   string  `json:"service,omitempty"`
		Banner    string  `json:"banner,omitempty"`
		Error     string  `json:"error,omitempty"`
	}

	jobs := make(chan int, len(cfg.Ports))
	for _, p := range cfg.Ports {
		jobs <- p
	}
	close(jobs)

	var mu sync.Mutex
	results := make([]scanEntry, 0, len(cfg.Ports))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				var ent scanEntry
				if proto == "udp" {
					ent = scanUDPPort(cfg.Target, p, timeout)
				} else {
					ent = scanTCPPort(cfg.Target, p, timeout, cfg.GrabBanner)
				}
				mu.Lock()
				results = append(results, ent)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return writeJSON(results)
}

func sanitizeBanner(b []byte, max int) string {
	var sb strings.Builder
	for _, c := range b {
		if sb.Len() >= max {
			break
		}
		if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(' ')
		} else {
			sb.WriteByte('.')
		}
	}
	return strings.TrimSpace(sb.String())
}

func scanTCPPort(target string, port int, timeout time.Duration, grab bool) struct {
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Open      bool    `json:"open"`
	Status    string  `json:"status"`
	LatencyMs float64 `json:"latencyMs"`
	Service   string  `json:"service,omitempty"`
	Banner    string  `json:"banner,omitempty"`
	Error     string  `json:"error,omitempty"`
} {
	type resT = struct {
		Port      int     `json:"port"`
		Protocol  string  `json:"protocol"`
		Open      bool    `json:"open"`
		Status    string  `json:"status"`
		LatencyMs float64 `json:"latencyMs"`
		Service   string  `json:"service,omitempty"`
		Banner    string  `json:"banner,omitempty"`
		Error     string  `json:"error,omitempty"`
	}
	t0 := time.Now()
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	ms := round2(time.Since(t0).Seconds() * 1000)
	if err != nil {
		status := "closed"
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			status = "filtered"
		}
		return resT{Port: port, Protocol: "tcp", Open: false, Status: status, LatencyMs: ms, Service: commonPortServices[port], Error: err.Error()}
	}
	defer conn.Close()

	svc := commonPortServices[port]
	banner := ""
	if grab {
		_ = conn.SetDeadline(time.Now().Add(minDuration(1*time.Second, timeout)))
		switch port {
		case 80, 8080, 8000, 8888, 9200:
			_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
		case 6379, 6380:
			_, _ = conn.Write([]byte("PING\r\n"))
		case 5060:
			_, _ = conn.Write([]byte(fmt.Sprintf("OPTIONS sip:%s:5060 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bKscan\r\nMax-Forwards: 70\r\nFrom: <sip:probe@webops>;tag=1\r\nTo: <sip:%s>\r\nCall-ID: scan@webops\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", target, target)))
		}
		buf := make([]byte, 256)
		if n, _ := conn.Read(buf); n > 0 {
			banner = sanitizeBanner(buf[:n], 160)
			low := strings.ToLower(banner)
			switch {
			case strings.HasPrefix(banner, "SSH-"):
				svc = "SSH"
			case strings.HasPrefix(banner, "HTTP/"):
				svc = "HTTP"
			case strings.HasPrefix(banner, "SIP/2.0"):
				svc = "SIP"
			case strings.Contains(banner, "+PONG") || strings.Contains(banner, "-NOAUTH"):
				svc = "Redis"
			case strings.Contains(low, "mysql") || strings.Contains(low, "mariadb"):
				svc = "MySQL"
			}
		}
	}
	return resT{Port: port, Protocol: "tcp", Open: true, Status: "open", LatencyMs: ms, Service: svc, Banner: banner}
}

func scanUDPPort(target string, port int, timeout time.Duration) struct {
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Open      bool    `json:"open"`
	Status    string  `json:"status"`
	LatencyMs float64 `json:"latencyMs"`
	Service   string  `json:"service,omitempty"`
	Banner    string  `json:"banner,omitempty"`
	Error     string  `json:"error,omitempty"`
} {
	type resT = struct {
		Port      int     `json:"port"`
		Protocol  string  `json:"protocol"`
		Open      bool    `json:"open"`
		Status    string  `json:"status"`
		LatencyMs float64 `json:"latencyMs"`
		Service   string  `json:"service,omitempty"`
		Banner    string  `json:"banner,omitempty"`
		Error     string  `json:"error,omitempty"`
	}
	t0 := time.Now()
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return resT{Port: port, Protocol: "udp", Open: false, Status: "closed", LatencyMs: round2(time.Since(t0).Seconds() * 1000), Service: commonPortServices[port], Error: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var payload []byte
	switch port {
	case 53:
		payload = []byte{0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x04, 'b', 'i', 'n', 'd', 0x00, 0x00, 0x10, 0x00, 0x03}
	case 5060:
		payload = []byte(fmt.Sprintf("OPTIONS sip:%s:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKscan\r\nMax-Forwards: 70\r\nFrom: <sip:probe@webops>;tag=1\r\nTo: <sip:%s>\r\nCall-ID: scan@webops\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", target, target))
	default:
		payload = []byte{0x00}
	}
	_, _ = conn.Write(payload)
	buf := make([]byte, 256)
	n, rerr := conn.Read(buf)
	ms := round2(time.Since(t0).Seconds() * 1000)
	if rerr == nil && n > 0 {
		return resT{Port: port, Protocol: "udp", Open: true, Status: "open", LatencyMs: ms, Service: commonPortServices[port], Banner: sanitizeBanner(buf[:n], 120)}
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		return resT{Port: port, Protocol: "udp", Open: true, Status: "open|filtered", LatencyMs: ms, Service: commonPortServices[port]}
	}
	return resT{Port: port, Protocol: "udp", Open: false, Status: "closed", LatencyMs: ms, Service: commonPortServices[port], Error: "ICMP port unreachable"}
}

// ---- Ephemeral TCP / UDP Echo Listener ----

func runEchoListener(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("usage: echo <tcp|udp> <bindAddr> <port> <durationSec>")
	}
	proto := strings.ToLower(args[0])
	bindAddr := args[1]
	port, _ := strconv.Atoi(args[2])
	dur, _ := strconv.Atoi(args[3])
	if dur <= 0 {
		dur = 30
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	deadline := time.Now().Add(time.Duration(dur) * time.Second)
	addr := net.JoinHostPort(bindAddr, strconv.Itoa(port))

	if proto == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		defer pc.Close()
		fmt.Printf("READY udp %s:%d\n", bindAddr, port)
		buf := make([]byte, 4096)
		for time.Now().Before(deadline) {
			select {
			case <-sigCh:
				fmt.Println("DONE")
				return nil
			default:
			}
			_ = pc.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				continue
			}
			preview := sanitizeBanner(buf[:n], 80)
			fmt.Printf("HIT from=%s bytes=%d data=%s\n", from.String(), n, preview)
			replyLen := n
			if replyLen > 256 {
				replyLen = 256
			}
			_, _ = pc.WriteTo(append([]byte("WEBOPS-ECHO: "), buf[:replyLen]...), from)
		}
		fmt.Println("DONE")
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Printf("READY tcp %s:%d\n", bindAddr, port)
	tln, _ := ln.(*net.TCPListener)
	for time.Now().Before(deadline) {
		select {
		case <-sigCh:
			fmt.Println("DONE")
			return nil
		default:
		}
		if tln != nil {
			_ = tln.SetDeadline(time.Now().Add(250 * time.Millisecond))
		}
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
			buf := make([]byte, 1024)
			n, _ := c.Read(buf)
			preview := sanitizeBanner(buf[:n], 80)
			fmt.Printf("HIT from=%s bytes=%d data=%s\n", c.RemoteAddr().String(), n, preview)
			replyLen := n
			if replyLen > 256 {
				replyLen = 256
			}
			_, _ = c.Write(append([]byte("WEBOPS-ECHO-OK\r\n"), buf[:replyLen]...))
		}(conn)
	}
	fmt.Println("DONE")
	return nil
}

// ---- Multi-Stream TCP Bandwidth Server / Client ----

func runBWSink(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: bwsrv <port> <durationSec> [reverse]")
	}
	port, _ := strconv.Atoi(args[0])
	dur, _ := strconv.Atoi(args[1])
	if dur <= 0 {
		dur = 5
	}
	reverse := len(args) > 2 && args[2] == "1"

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("READY")

	deadline := time.Now().Add(time.Duration(dur+8) * time.Second)
	tln, _ := ln.(*net.TCPListener)
	var wg sync.WaitGroup
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = 'W'
	}

	for time.Now().Before(deadline) {
		if tln != nil {
			_ = tln.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			if reverse {
				end := time.Now().Add(time.Duration(dur) * time.Second)
				for time.Now().Before(end) {
					if _, werr := c.Write(payload); werr != nil {
						break
					}
				}
			} else {
				_, _ = io.Copy(io.Discard, c)
			}
		}(conn)
	}
	wg.Wait()
	return nil
}

func runBWClient(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("usage: bwcli <target> <port> <durationSec> <streams> [reverse]")
	}
	target := args[0]
	port, _ := strconv.Atoi(args[1])
	dur, _ := strconv.Atoi(args[2])
	streams, _ := strconv.Atoi(args[3])
	reverse := len(args) > 4 && args[4] == "1"
	if dur <= 0 {
		dur = 5
	}
	if streams < 1 {
		streams = 1
	}
	if streams > 8 {
		streams = 8
	}

	addr := net.JoinHostPort(target, strconv.Itoa(port))
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = 'W'
	}

	var totalBytes int64
	var mu sync.Mutex
	var errs []string
	t0 := time.Now()
	end := t0.Add(time.Duration(dur) * time.Second)

	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				mu.Lock()
				errs = append(errs, err.Error())
				mu.Unlock()
				return
			}
			defer conn.Close()
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			if reverse {
				_ = conn.SetReadDeadline(end.Add(2 * time.Second))
				buf := make([]byte, 128*1024)
				for time.Now().Before(end) {
					n, rerr := conn.Read(buf)
					if n > 0 {
						atomic.AddInt64(&totalBytes, int64(n))
					}
					if rerr != nil {
						break
					}
				}
			} else {
				for time.Now().Before(end) {
					n, werr := conn.Write(payload)
					if n > 0 {
						atomic.AddInt64(&totalBytes, int64(n))
					}
					if werr != nil {
						break
					}
				}
			}
		}()
	}
	wg.Wait()

	elapsed := time.Since(t0).Seconds()
	if elapsed < 0.01 {
		elapsed = 0.01
	}
	mbps := round2((float64(totalBytes) * 8.0) / (elapsed * 1_000_000.0))
	errStr := ""
	if len(errs) > 0 && totalBytes == 0 {
		errStr = strings.Join(errs, "; ")
	}
	return writeJSON(map[string]any{
		"engine":      "go_tcp",
		"durationSec": round2(elapsed),
		"bytesSent":   totalBytes,
		"mbps":        mbps,
		"error":       errStr,
	})
}
