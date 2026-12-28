package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type protoServerCfg struct {
	Protocol     string            `json:"protocol"`     // http | tls | dns | sip | raw
	Transport    string            `json:"transport"`    // http|https, tls, udp|tcp, udp|tcp, tcp|udp|ws
	BindAddr     string            `json:"bindAddr"`     // default 0.0.0.0
	Port         int               `json:"port"`         // protocol-specific default
	DurationSec  int               `json:"durationSec"`  // default 120, max 600
	ResponseCode int               `json:"responseCode"` // HTTP/SIP status code (default 200)
	ContentType  string            `json:"contentType"`  // HTTP/SIP Content-Type
	ResponseBody string            `json:"responseBody"` // HTTP/SIP/TLS/Raw reply body
	Headers      map[string]string `json:"headers"`      // HTTP custom response headers
	// TLS options
	ServerName    string `json:"serverName"`    // self-signed cert CN / SAN
	MinTLSVersion string `json:"minTlsVersion"` // "1.2" | "1.3"
	// DNS options
	DNSAnswerIP   string `json:"dnsAnswerIp"`   // default A record answer (e.g. 127.0.0.1)
	DNSAnswerIPv6 string `json:"dnsAnswerIpv6"` // optional AAAA answer
	DNSAnswerText string `json:"dnsAnswerText"` // optional TXT/CNAME answer
	DNSRCode      string `json:"dnsRcode"`      // NOERROR | NXDOMAIN | SERVFAIL | REFUSED
	DNSTTL        int    `json:"dnsTtl"`        // default 60
	// SIP options
	ServerID     string `json:"serverId"`
	Realm        string `json:"realm"`
	ServerHeader string `json:"serverHeader"`
	RequireAuth  bool   `json:"requireAuth"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	// Raw / WS options
	ReplyMode string `json:"replyMode"` // echo | fixed | none
}

type protoServerEvent struct {
	Seq         int64             `json:"seq"`
	Timestamp   string            `json:"timestamp"`
	RemoteAddr  string            `json:"remoteAddr"`
	Protocol    string            `json:"protocol"`
	Transport   string            `json:"transport"`
	Method      string            `json:"method,omitempty"`
	Target      string            `json:"target,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	StatusCode  int               `json:"statusCode,omitempty"`
	StatusText  string            `json:"statusText,omitempty"`
	AuthStatus  string            `json:"authStatus,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	RequestRaw  string            `json:"requestRaw,omitempty"`
	ResponseRaw string            `json:"responseRaw,omitempty"`
	Error       string            `json:"error,omitempty"`
}

var protoOutMu sync.Mutex

func emitProtoEvent(ev protoServerEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	protoOutMu.Lock()
	fmt.Printf("MSG %s\n", string(b))
	protoOutMu.Unlock()
}

func runProtoServer() error {
	var cfg protoServerCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	cfg.Protocol = strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if cfg.BindAddr == "" {
		cfg.BindAddr = "0.0.0.0"
	}
	if cfg.DurationSec <= 0 {
		cfg.DurationSec = 120
	}
	if cfg.DurationSec > 600 {
		cfg.DurationSec = 600
	}

	switch cfg.Protocol {
	case "http":
		return runHTTPProtoServer(cfg)
	case "tls":
		return runTLSProtoServer(cfg)
	case "dns":
		return runDNSProtoServer(cfg)
	case "sip":
		return runSIPProtoServer(cfg)
	case "raw":
		return runRawProtoServer(cfg)
	default:
		return fmt.Errorf("unsupported protocol server: %q", cfg.Protocol)
	}
}

func generateSelfSignedCert(serverName string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	cn := strings.TrimSpace(serverName)
	if cn == "" {
		cn = "webops-test.local"
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"WebOps NetDebug Mock Server"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if ip := net.ParseIP(cn); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// ---- 1. HTTP / HTTPS Mock Server ----

func runHTTPProtoServer(cfg protoServerCfg) error {
	useTLS := strings.EqualFold(cfg.Transport, "https") || strings.EqualFold(cfg.Transport, "tls")
	transport := "http"
	if useTLS {
		transport = "https"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		if useTLS {
			cfg.Port = 18443
		} else {
			cfg.Port = 18080
		}
	}
	statusCode := cfg.ResponseCode
	if statusCode < 100 || statusCode > 599 {
		statusCode = 200
	}
	respBody := cfg.ResponseBody
	if respBody == "" {
		respBody = `{"ok":true,"server":"WebOps-NetDebug"}`
	}
	ct := strings.TrimSpace(cfg.ContentType)
	if ct == "" {
		if strings.HasPrefix(strings.TrimSpace(respBody), "{") || strings.HasPrefix(strings.TrimSpace(respBody), "[") {
			ct = "application/json; charset=utf-8"
		} else {
			ct = "text/plain; charset=utf-8"
		}
	}

	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s %s: %w", transport, addr, err)
	}
	defer ln.Close()

	var tlsCfg *tls.Config
	if useTLS {
		cert, cerr := generateSelfSignedCert(cfg.ServerName)
		if cerr != nil {
			return fmt.Errorf("generate TLS cert: %w", cerr)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		}
		ln = tls.NewListener(ln, tlsCfg)
	}

	var seq atomic.Int64
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 128*1024))
		_ = r.Body.Close()

		var reqRaw strings.Builder
		reqRaw.WriteString(fmt.Sprintf("%s %s %s\r\n", r.Method, r.URL.RequestURI(), r.Proto))
		reqRaw.WriteString(fmt.Sprintf("Host: %s\r\n", r.Host))
		for k, vals := range r.Header {
			for _, v := range vals {
				reqRaw.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
		}
		reqRaw.WriteString("\r\n")
		if len(bodyBytes) > 0 {
			reqRaw.Write(bodyBytes)
		}

		w.Header().Set("Content-Type", ct)
		w.Header().Set("Server", "WebOps-HTTP-Mock/1.0")
		for k, v := range cfg.Headers {
			k = strings.TrimSpace(k)
			if k != "" && !strings.ContainsAny(k+v, "\r\n") {
				w.Header().Set(k, strings.TrimSpace(v))
			}
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respBody))

		var respRaw strings.Builder
		respRaw.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", statusCode, http.StatusText(statusCode)))
		for k, vals := range w.Header() {
			for _, v := range vals {
				respRaw.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
		}
		respRaw.WriteString(fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(respBody), respBody))

		meta := map[string]string{
			"host":       r.Host,
			"proto":      r.Proto,
			"userAgent":  r.UserAgent(),
			"reqBytes":   strconv.Itoa(len(bodyBytes)),
			"respBytes":  strconv.Itoa(len(respBody)),
		}
		if r.TLS != nil && r.TLS.ServerName != "" {
			meta["sni"] = r.TLS.ServerName
		}

		emitProtoEvent(protoServerEvent{
			Seq:         seq.Add(1),
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			RemoteAddr:  r.RemoteAddr,
			Protocol:    "http",
			Transport:   transport,
			Method:      r.Method,
			Target:      r.URL.RequestURI(),
			Summary:     fmt.Sprintf("%s %s -> %d (%d B)", r.Method, r.URL.Path, statusCode, len(respBody)),
			StatusCode:  statusCode,
			StatusText:  http.StatusText(statusCode),
			Meta:        meta,
			RequestRaw:  reqRaw.String(),
			ResponseRaw: respRaw.String(),
		})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("READY http %s %s\n", transport, ln.Addr().String())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = srv.Serve(ln)
	}()

	select {
	case <-sigCh:
	case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv.Shutdown(shutCtx)
	cancel()
	<-doneCh
	fmt.Println("DONE")
	return nil
}

// ---- 2. TLS Handshake & Echo Mock Server ----

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func runTLSProtoServer(cfg protoServerCfg) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 18443
	}
	cert, err := generateSelfSignedCert(cfg.ServerName)
	if err != nil {
		return fmt.Errorf("generate TLS cert: %w", err)
	}
	minVer := uint16(tls.VersionTLS12)
	if strings.TrimSpace(cfg.MinTLSVersion) == "1.3" {
		minVer = tls.VersionTLS13
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen tls %s: %w", addr, err)
	}
	defer rawLn.Close()

	fmt.Printf("READY tls tls %s\n", rawLn.Addr().String())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	deadline := time.Now().Add(time.Duration(cfg.DurationSec) * time.Second)
	go func() {
		select {
		case <-sigCh:
			_ = rawLn.Close()
		case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
			_ = rawLn.Close()
		}
	}()

	var seq atomic.Int64
	var wg sync.WaitGroup
	for time.Now().Before(deadline) {
		if tl, ok := rawLn.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := rawLn.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			remote := c.RemoteAddr().String()
			tc := tls.Server(c, tlsCfg)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if herr := tc.Handshake(); herr != nil {
				emitProtoEvent(protoServerEvent{
					Seq:        seq.Add(1),
					Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
					RemoteAddr: remote,
					Protocol:   "tls",
					Transport:  "tls",
					Method:     "HANDSHAKE",
					StatusText: "FAILED",
					Summary:    "TLS handshake failed: " + herr.Error(),
					Error:      herr.Error(),
				})
				return
			}
			st := tc.ConnectionState()
			ver := tlsVersionName(st.Version)
			cipher := tls.CipherSuiteName(st.CipherSuite)
			sni := st.ServerName
			alpn := st.NegotiatedProtocol

			// Read optional short application payload
			_ = tc.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
			buf := make([]byte, 8192)
			n, _ := tc.Read(buf)
			reqPayload := ""
			if n > 0 {
				reqPayload = string(buf[:n])
			}
			reply := cfg.ResponseBody
			if reply == "" {
				reply = fmt.Sprintf("WebOps TLS Server OK (%s / %s / SNI=%s)\r\n", ver, cipher, sni)
			}
			_, _ = tc.Write([]byte(reply))

			emitProtoEvent(protoServerEvent{
				Seq:        seq.Add(1),
				Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
				RemoteAddr: remote,
				Protocol:   "tls",
				Transport:  "tls",
				Method:     ver,
				Target:     firstNonEmpty(sni, "(no SNI)"),
				StatusCode: 200,
				StatusText: "HANDSHAKE OK",
				Summary:    fmt.Sprintf("%s · %s%s", ver, cipher, func() string { if alpn != "" { return " · ALPN:" + alpn }; return "" }()),
				Meta: map[string]string{
					"version": ver,
					"cipher":  cipher,
					"sni":     sni,
					"alpn":    alpn,
					"certCN":  firstNonEmpty(cfg.ServerName, "webops-test.local"),
				},
				RequestRaw:  reqPayload,
				ResponseRaw: reply,
			})
		}(conn)
	}
	_ = rawLn.Close()
	wg.Wait()
	fmt.Println("DONE")
	return nil
}

// ---- 3. DNS Mock Server (RFC 1035 UDP / TCP) ----

func dnsQTypeName(q uint16) string {
	switch q {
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
		return fmt.Sprintf("TYPE%d", q)
	}
}

func dnsRCodeFromString(s string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "NXDOMAIN":
		return 3
	case "SERVFAIL":
		return 2
	case "REFUSED":
		return 5
	case "FORMERR":
		return 1
	default:
		return 0 // NOERROR
	}
}

func dnsRCodeLabel(rc uint16) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE-%d", rc)
	}
}

func encodeDNSNameRaw(name string) []byte {
	name = strings.Trim(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, lbl := range strings.Split(name, ".") {
		if len(lbl) > 63 {
			lbl = lbl[:63]
		}
		out = append(out, byte(len(lbl)))
		out = append(out, []byte(lbl)...)
	}
	out = append(out, 0)
	return out
}

func buildDNSServerResponse(reqPkt []byte, cfg protoServerCfg) (respPkt []byte, qname string, qtypeName string, rcodeStr string, answerSummary string, ok bool) {
	if len(reqPkt) < 12 {
		return nil, "", "", "", "", false
	}
	txID := binary.BigEndian.Uint16(reqPkt[0:2])
	reqFlags := binary.BigEndian.Uint16(reqPkt[2:4])
	qdCount := binary.BigEndian.Uint16(reqPkt[4:6])
	if qdCount == 0 {
		return nil, "", "", "", "", false
	}
	name, nextOff := readDNSName(reqPkt, 12, 0)
	if nextOff <= 12 || nextOff+4 > len(reqPkt) {
		return nil, "", "", "", "", false
	}
	qtype := binary.BigEndian.Uint16(reqPkt[nextOff : nextOff+2])
	qclass := binary.BigEndian.Uint16(reqPkt[nextOff+2 : nextOff+4])
	qend := nextOff + 4
	qname = strings.TrimSuffix(name, ".")
	qtypeName = dnsQTypeName(qtype)

	rcode := dnsRCodeFromString(cfg.DNSRCode)
	rcodeStr = dnsRCodeLabel(rcode)
	ttl := uint32(cfg.DNSTTL)
	if ttl == 0 {
		ttl = 60
	}

	var rdata []byte
	var ansType uint16
	if rcode == 0 {
		switch qtype {
		case 1, 255: // A or ANY
			ipStr := strings.TrimSpace(cfg.DNSAnswerIP)
			if ipStr == "" {
				ipStr = "127.0.0.1"
			}
			if ip := net.ParseIP(ipStr).To4(); ip != nil {
				ansType = 1
				rdata = ip
				answerSummary = fmt.Sprintf("A %s (TTL %d)", ip.String(), ttl)
			}
		case 28: // AAAA
			ip6Str := strings.TrimSpace(cfg.DNSAnswerIPv6)
			if ip6Str == "" {
				ip6Str = "::1"
			}
			if ip := net.ParseIP(ip6Str).To16(); ip != nil && ip.To4() == nil {
				ansType = 28
				rdata = ip
				answerSummary = fmt.Sprintf("AAAA %s (TTL %d)", ip.String(), ttl)
			}
		case 16: // TXT
			txt := cfg.DNSAnswerText
			if txt == "" {
				txt = "webops-dns-mock"
			}
			if len(txt) > 250 {
				txt = txt[:250]
			}
			ansType = 16
			rdata = append([]byte{byte(len(txt))}, []byte(txt)...)
			answerSummary = fmt.Sprintf("TXT %q (TTL %d)", txt, ttl)
		case 5: // CNAME
			target := strings.TrimSpace(cfg.DNSAnswerText)
			if target == "" {
				target = "mock.webops.local"
			}
			ansType = 5
			rdata = encodeDNSNameRaw(target)
			answerSummary = fmt.Sprintf("CNAME %s (TTL %d)", target, ttl)
		}
	}

	var out bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	// QR=1 (response), AA=1 (authoritative), preserve RD, set RA=1, set RCODE
	respFlags := uint16(0x8400) | (reqFlags & 0x0100) | 0x0080 | (rcode & 0x000f)
	binary.BigEndian.PutUint16(hdr[2:4], respFlags)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT
	if len(rdata) > 0 {
		binary.BigEndian.PutUint16(hdr[6:8], 1) // ANCOUNT
	}
	out.Write(hdr[:])
	// Echo Question section verbatim
	out.Write(reqPkt[12:qend])

	if len(rdata) > 0 {
		// Name pointer to offset 12 (0xC00C)
		var rr [12]byte
		binary.BigEndian.PutUint16(rr[0:2], 0xc00c)
		binary.BigEndian.PutUint16(rr[2:4], ansType)
		binary.BigEndian.PutUint16(rr[4:6], qclass)
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
		out.Write(rr[:])
		out.Write(rdata)
	}
	if answerSummary == "" {
		answerSummary = rcodeStr
	}
	return out.Bytes(), qname, qtypeName, rcodeStr, answerSummary, true
}

func runDNSProtoServer(cfg protoServerCfg) error {
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport != "tcp" {
		transport = "udp"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 15353
	}
	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	deadline := time.Now().Add(time.Duration(cfg.DurationSec) * time.Second)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	var seq atomic.Int64

	if transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("listen dns udp %s: %w", addr, err)
		}
		defer pc.Close()
		fmt.Printf("READY dns udp %s\n", pc.LocalAddr().String())
		go func() {
			select {
			case <-sigCh:
				_ = pc.Close()
			case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
				_ = pc.Close()
			}
		}()

		buf := make([]byte, 4096)
		for time.Now().Before(deadline) {
			_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				break
			}
			if n < 12 {
				continue
			}
			resp, qname, qtype, rcodeStr, ansSummary, ok := buildDNSServerResponse(buf[:n], cfg)
			if !ok {
				continue
			}
			_, _ = pc.WriteTo(resp, from)
			emitProtoEvent(protoServerEvent{
				Seq:         seq.Add(1),
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				RemoteAddr:  from.String(),
				Protocol:    "dns",
				Transport:   "udp",
				Method:      qtype,
				Target:      qname,
				StatusText:  rcodeStr,
				Summary:     fmt.Sprintf("%s %s -> %s", qtype, qname, ansSummary),
				Meta:        map[string]string{"qname": qname, "qtype": qtype, "rcode": rcodeStr, "answer": ansSummary},
				RequestRaw:  fmt.Sprintf("DNS Query (%d bytes): %s IN %s\nHEX: %s", n, qname, qtype, hex.EncodeToString(buf[:n])),
				ResponseRaw: fmt.Sprintf("DNS Response (%d bytes): %s -> %s\nHEX: %s", len(resp), rcodeStr, ansSummary, hex.EncodeToString(resp)),
			})
		}
		fmt.Println("DONE")
		return nil
	}

	// TCP DNS Server (2-byte length prefix)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen dns tcp %s: %w", addr, err)
	}
	defer ln.Close()
	fmt.Printf("READY dns tcp %s\n", ln.Addr().String())
	go func() {
		select {
		case <-sigCh:
			_ = ln.Close()
		case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	for time.Now().Before(deadline) {
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if qlen < 12 || qlen > 4096 {
				return
			}
			qbuf := make([]byte, qlen)
			if _, err := io.ReadFull(c, qbuf); err != nil {
				return
			}
			resp, qname, qtype, rcodeStr, ansSummary, ok := buildDNSServerResponse(qbuf, cfg)
			if !ok {
				return
			}
			var rlen [2]byte
			binary.BigEndian.PutUint16(rlen[:], uint16(len(resp)))
			_, _ = c.Write(rlen[:])
			_, _ = c.Write(resp)
			emitProtoEvent(protoServerEvent{
				Seq:         seq.Add(1),
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				RemoteAddr:  c.RemoteAddr().String(),
				Protocol:    "dns",
				Transport:   "tcp",
				Method:      qtype,
				Target:      qname,
				StatusText:  rcodeStr,
				Summary:     fmt.Sprintf("%s %s -> %s", qtype, qname, ansSummary),
				Meta:        map[string]string{"qname": qname, "qtype": qtype, "rcode": rcodeStr, "answer": ansSummary},
				RequestRaw:  fmt.Sprintf("DNS TCP Query (%d bytes): %s IN %s\nHEX: %s", len(qbuf), qname, qtype, hex.EncodeToString(qbuf)),
				ResponseRaw: fmt.Sprintf("DNS TCP Response (%d bytes): %s -> %s\nHEX: %s", len(resp), rcodeStr, ansSummary, hex.EncodeToString(resp)),
			})
		}(conn)
	}
	_ = ln.Close()
	wg.Wait()
	fmt.Println("DONE")
	return nil
}

// ---- 4. SIP Server Bridge (wraps sipServerRuntime into uniform protoServerEvent) ----

func runSIPProtoServer(cfg protoServerCfg) error {
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport != "tcp" {
		transport = "udp"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 5060
	}
	scfg := sipServerCfg{
		Transport:    transport,
		BindAddr:     cfg.BindAddr,
		Port:         cfg.Port,
		DurationSec:  cfg.DurationSec,
		ServerID:     cfg.ServerID,
		Realm:        cfg.Realm,
		ServerHeader: cfg.ServerHeader,
		RequireAuth:  cfg.RequireAuth,
		Username:     cfg.Username,
		Password:     cfg.Password,
		ResponseCode: cfg.ResponseCode,
		ResponseBody: cfg.ResponseBody,
		ContentType:  cfg.ContentType,
	}
	rt := newSIPServerRuntime(scfg)
	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	deadline := time.Now().Add(time.Duration(cfg.DurationSec) * time.Second)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	emitSIP := func(ev sipServerMsgEvent) {
		summary := fmt.Sprintf("%s %s -> %d %s", ev.Method, ev.RequestURI, ev.StatusCode, ev.StatusText)
		if ev.StatusCode == 0 {
			summary = fmt.Sprintf("%s %s (no response)", ev.Method, ev.RequestURI)
		}
		meta := map[string]string{
			"from":      ev.From,
			"to":        ev.To,
			"callId":    ev.CallID,
			"cseq":      ev.CSeq,
			"userAgent": ev.UserAgent,
		}
		if rt.cfg.ServerID != "" {
			meta["serverId"] = rt.cfg.ServerID
			if !strings.Contains(ev.RequestURI, rt.cfg.ServerID) && !strings.Contains(ev.To, rt.cfg.ServerID) && ev.Method != "REGISTER" {
				meta["serverIdMatch"] = "mismatch"
				summary += " [ServerID mismatch]"
			}
		}
		emitProtoEvent(protoServerEvent{
			Seq:         ev.Seq,
			Timestamp:   ev.Timestamp,
			RemoteAddr:  ev.RemoteAddr,
			Protocol:    "sip",
			Transport:   ev.Transport,
			Method:      ev.Method,
			Target:      ev.RequestURI,
			Summary:     summary,
			StatusCode:  ev.StatusCode,
			StatusText:  ev.StatusText,
			AuthStatus:  ev.AuthStatus,
			Meta:        meta,
			RequestRaw:  ev.RequestRaw,
			ResponseRaw: ev.ResponseRaw,
		})
	}

	if transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("listen sip udp %s: %w", addr, err)
		}
		defer pc.Close()
		fmt.Printf("READY sip udp %s\n", pc.LocalAddr().String())
		go func() {
			select {
			case <-sigCh:
				_ = pc.Close()
			case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
				_ = pc.Close()
			}
		}()

		buf := make([]byte, 65535)
		for time.Now().Before(deadline) {
			_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				break
			}
			if n <= 0 {
				continue
			}
			raw := string(buf[:n])
			if strings.TrimSpace(raw) == "" {
				continue
			}
			resp, ev := rt.handleIncoming(raw, from.String(), "udp")
			if resp != "" {
				_, _ = pc.WriteTo([]byte(resp), from)
			}
			emitSIP(ev)
		}
		fmt.Println("DONE")
		return nil
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen sip tcp %s: %w", addr, err)
	}
	defer ln.Close()
	fmt.Printf("READY sip tcp %s\n", ln.Addr().String())
	go func() {
		select {
		case <-sigCh:
			_ = ln.Close()
		case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	for time.Now().Before(deadline) {
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			remote := c.RemoteAddr().String()
			buf := make([]byte, 65535)
			var acc []byte
			for time.Now().Before(deadline) {
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, rerr := c.Read(buf)
				if n > 0 {
					acc = append(acc, buf[:n]...)
					for {
						trimmed := strings.TrimLeft(string(acc), "\r\n")
						if len(trimmed) != len(acc) {
							acc = []byte(trimmed)
						}
						if len(acc) == 0 {
							break
						}
						complete, msg := extractCompleteSIPMessage(acc)
						if !complete {
							break
						}
						acc = acc[len(msg):]
						resp, ev := rt.handleIncoming(msg, remote, "tcp")
						if resp != "" {
							_, _ = c.Write([]byte(resp))
						}
						emitSIP(ev)
					}
					if len(acc) > 256*1024 {
						return
					}
				}
				if rerr != nil {
					if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
		}(conn)
	}
	_ = ln.Close()
	wg.Wait()
	fmt.Println("DONE")
	return nil
}

// ---- 5. Raw TCP / UDP / WebSocket Mock Server ----

func computeWSAccept(key string) string {
	h := sha1.Sum([]byte(strings.TrimSpace(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var lb [8]byte
		binary.BigEndian.PutUint64(lb[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, lb[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readWSFrame(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	b1, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	b2, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	opcode = b1 & 0x0f
	masked := (b2 & 0x80) != 0
	pLen := uint64(b2 & 0x7f)
	if pLen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		pLen = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if pLen == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		pLen = binary.BigEndian.Uint64(ext[:])
	}
	if pLen > 1024*1024 {
		return 0, nil, fmt.Errorf("ws frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, pLen)
	if pLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
	}
	return opcode, payload, nil
}

func runRawProtoServer(cfg protoServerCfg) error {
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport != "udp" && transport != "ws" {
		transport = "tcp"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 19090
	}
	replyMode := strings.ToLower(strings.TrimSpace(cfg.ReplyMode))
	if replyMode == "" {
		replyMode = "echo"
	}
	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	deadline := time.Now().Add(time.Duration(cfg.DurationSec) * time.Second)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	var seq atomic.Int64

	buildReply := func(in []byte) []byte {
		switch replyMode {
		case "none":
			return nil
		case "fixed":
			return []byte(cfg.ResponseBody)
		default:
			if len(in) > 0 {
				return in
			}
			return []byte("OK\r\n")
		}
	}

	if transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("listen udp %s: %w", addr, err)
		}
		defer pc.Close()
		fmt.Printf("READY raw udp %s\n", pc.LocalAddr().String())
		go func() {
			select {
			case <-sigCh:
				_ = pc.Close()
			case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
				_ = pc.Close()
			}
		}()

		buf := make([]byte, 65535)
		for time.Now().Before(deadline) {
			_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				break
			}
			in := append([]byte(nil), buf[:n]...)
			rep := buildReply(in)
			if len(rep) > 0 {
				_, _ = pc.WriteTo(rep, from)
			}
			emitProtoEvent(protoServerEvent{
				Seq:         seq.Add(1),
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				RemoteAddr:  from.String(),
				Protocol:    "raw",
				Transport:   "udp",
				Method:      "UDP",
				Target:      pc.LocalAddr().String(),
				StatusCode:  200,
				StatusText:  fmt.Sprintf("%d B", n),
				Summary:     fmt.Sprintf("UDP %d bytes recv -> %d bytes reply", n, len(rep)),
				Meta:        map[string]string{"bytesRecv": strconv.Itoa(n), "bytesSent": strconv.Itoa(len(rep)), "hex": hex.EncodeToString(in)},
				RequestRaw:  string(in),
				ResponseRaw: string(rep),
			})
		}
		fmt.Println("DONE")
		return nil
	}

	// TCP or WebSocket Server
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s %s: %w", transport, addr, err)
	}
	defer ln.Close()
	fmt.Printf("READY raw %s %s\n", transport, ln.Addr().String())
	go func() {
		select {
		case <-sigCh:
			_ = ln.Close()
		case <-time.After(time.Duration(cfg.DurationSec) * time.Second):
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	for time.Now().Before(deadline) {
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			remote := c.RemoteAddr().String()

			if transport == "ws" {
				br := bufio.NewReader(c)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				req, rerr := http.ReadRequest(br)
				if rerr != nil {
					return
				}
				wsKey := req.Header.Get("Sec-WebSocket-Key")
				if wsKey == "" {
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				accept := computeWSAccept(wsKey)
				upgradeResp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
				if _, err := c.Write([]byte(upgradeResp)); err != nil {
					return
				}
				for time.Now().Before(deadline) {
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					op, payload, ferr := readWSFrame(br)
					if ferr != nil {
						if ne, ok := ferr.(net.Error); ok && ne.Timeout() {
							continue
						}
						return
					}
					if op == 8 { // Close
						_ = writeWSFrame(c, 8, nil)
						return
					}
					if op == 9 { // Ping -> Pong
						_ = writeWSFrame(c, 10, payload)
						continue
					}
					rep := buildReply(payload)
					if len(rep) > 0 {
						_ = writeWSFrame(c, op, rep)
					}
					emitProtoEvent(protoServerEvent{
						Seq:         seq.Add(1),
						Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
						RemoteAddr:  remote,
						Protocol:    "raw",
						Transport:   "ws",
						Method:      "WS",
						Target:      req.URL.RequestURI(),
						StatusCode:  101,
						StatusText:  fmt.Sprintf("%d B", len(payload)),
						Summary:     fmt.Sprintf("WS %s · %d bytes -> %d bytes reply", req.URL.Path, len(payload), len(rep)),
						Meta:        map[string]string{"path": req.URL.RequestURI(), "bytesRecv": strconv.Itoa(len(payload)), "bytesSent": strconv.Itoa(len(rep))},
						RequestRaw:  string(payload),
						ResponseRaw: string(rep),
					})
				}
				return
			}

			// Plain TCP server
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 32*1024)
			n, _ := c.Read(buf)
			in := append([]byte(nil), buf[:n]...)
			rep := buildReply(in)
			if len(rep) > 0 {
				_, _ = c.Write(rep)
			}
			emitProtoEvent(protoServerEvent{
				Seq:         seq.Add(1),
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				RemoteAddr:  remote,
				Protocol:    "raw",
				Transport:   "tcp",
				Method:      "TCP",
				Target:      ln.Addr().String(),
				StatusCode:  200,
				StatusText:  fmt.Sprintf("%d B", n),
				Summary:     fmt.Sprintf("TCP %d bytes recv -> %d bytes reply", n, len(rep)),
				Meta:        map[string]string{"bytesRecv": strconv.Itoa(n), "bytesSent": strconv.Itoa(len(rep)), "hex": hex.EncodeToString(in)},
				RequestRaw:  string(in),
				ResponseRaw: string(rep),
			})
		}(conn)
	}
	_ = ln.Close()
	wg.Wait()
	fmt.Println("DONE")
	return nil
}
