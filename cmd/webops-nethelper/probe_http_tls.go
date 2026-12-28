package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"time"
)

type httpProbeCfg struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	TimeoutSec      int               `json:"timeoutSec"`
	FollowRedirects bool              `json:"followRedirects"`
	InsecureTLS     bool              `json:"insecureTls"`
	ProxyURL        string            `json:"proxyUrl"`
	ResolveOverride string            `json:"resolveOverride"`
}

func runHTTPProbe() error {
	var cfg httpProbeCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	if cfg.Method == "" {
		cfg.Method = "GET"
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}

	// Optional resolve override: host:port:ip
	var overrideHost, overridePort, overrideIP string
	if s := strings.TrimSpace(cfg.ResolveOverride); s != "" {
		parts := strings.SplitN(s, ":", 3)
		if len(parts) == 3 {
			overrideHost = strings.ToLower(strings.TrimSpace(parts[0]))
			overridePort = strings.TrimSpace(parts[1])
			overrideIP = strings.TrimSpace(parts[2])
		}
	}

	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 0}
	var remoteIP string
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureTLS,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialAddr := addr
			if overrideIP != "" {
				h, p, err := net.SplitHostPort(addr)
				if err == nil && strings.ToLower(h) == overrideHost && (overridePort == "" || p == overridePort) {
					dialAddr = net.JoinHostPort(overrideIP, p)
				}
			}
			conn, err := dialer.DialContext(ctx, network, dialAddr)
			if err == nil && conn.RemoteAddr() != nil {
				if h, _, e := net.SplitHostPort(conn.RemoteAddr().String()); e == nil {
					remoteIP = h
				}
			}
			return conn, err
		},
	}
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		if pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}

	redirects := 0
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			redirects = len(via)
			return nil
		},
	}

	var tStart, tDNSStart, tDNSDone, tConnStart, tConnDone, tTLSStart, tTLSDone, tFirstByte time.Time
	trace := &httptrace.ClientTrace{
		DNSStart:             func(_ httptrace.DNSStartInfo) { tDNSStart = time.Now() },
		DNSDone:              func(_ httptrace.DNSDoneInfo) { tDNSDone = time.Now() },
		ConnectStart:         func(_, _ string) { tConnStart = time.Now() },
		ConnectDone:          func(_, _ string, _ error) { tConnDone = time.Now() },
		TLSHandshakeStart:    func() { tTLSStart = time.Now() },
		TLSHandshakeDone:     func(_ tls.ConnectionState, _ error) { tTLSDone = time.Now() },
		GotFirstResponseByte: func() { tFirstByte = time.Now() },
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), cfg.Method, cfg.URL, strings.NewReader(cfg.Body))
	if err != nil {
		return writeJSON(map[string]any{"engine": "go_helper", "error": err.Error()})
	}
	req.Header.Set("User-Agent", "WebOps-NetDebug/1.0")
	for k, v := range cfg.Headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}

	tStart = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		tEnd := time.Now()
		return writeJSON(map[string]any{
			"engine": "go_helper",
			"error":  err.Error(),
			"timing": map[string]any{
				"totalMs":  round2(tEnd.Sub(tStart).Seconds() * 1000),
				"remoteIp": remoteIP,
			},
		})
	}
	defer resp.Body.Close()

	const maxPreview = 256 * 1024
	var bodyBuf bytes.Buffer
	var totalRead int64
	tmp := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			totalRead += int64(n)
			if bodyBuf.Len() < maxPreview {
				rem := maxPreview - bodyBuf.Len()
				if n < rem {
					rem = n
				}
				bodyBuf.Write(tmp[:rem])
			}
			if totalRead > 8*1024*1024 {
				break
			}
		}
		if rerr != nil {
			if rerr != io.EOF {
				break
			}
			break
		}
	}
	tEnd := time.Now()

	dnsMs := 0.0
	if !tDNSStart.IsZero() && !tDNSDone.IsZero() {
		dnsMs = tDNSDone.Sub(tDNSStart).Seconds() * 1000
	}
	tcpMs := 0.0
	if !tConnStart.IsZero() && !tConnDone.IsZero() {
		tcpMs = tConnDone.Sub(tConnStart).Seconds() * 1000
	}
	tlsMs := 0.0
	if !tTLSStart.IsZero() && !tTLSDone.IsZero() {
		tlsMs = tTLSDone.Sub(tTLSStart).Seconds() * 1000
	}
	ttfbBase := tTLSDone
	if ttfbBase.IsZero() {
		ttfbBase = tConnDone
	}
	if ttfbBase.IsZero() {
		ttfbBase = tStart
	}
	ttfbMs := 0.0
	if !tFirstByte.IsZero() && tFirstByte.After(ttfbBase) {
		ttfbMs = tFirstByte.Sub(ttfbBase).Seconds() * 1000
	}
	transferBase := tFirstByte
	if transferBase.IsZero() {
		transferBase = tEnd
	}
	transferMs := tEnd.Sub(transferBase).Seconds() * 1000
	totalMs := tEnd.Sub(tStart).Seconds() * 1000

	headersMap := make(map[string]string, len(resp.Header))
	var rawHdr strings.Builder
	rawHdr.WriteString(fmt.Sprintf("%s %s\r\n", resp.Proto, resp.Status))
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		joined := strings.Join(resp.Header[k], ", ")
		headersMap[k] = joined
		for _, v := range resp.Header[k] {
			rawHdr.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}

	statusText := strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprintf("%d", resp.StatusCode)))
	return writeJSON(map[string]any{
		"engine":        "go_helper",
		"statusCode":    resp.StatusCode,
		"statusText":    statusText,
		"headers":       headersMap,
		"rawHeaders":    strings.TrimSpace(rawHdr.String()),
		"body":          bodyBuf.String(),
		"bodyTruncated": totalRead > maxPreview,
		"timing": map[string]any{
			"dnsMs":        round2(dnsMs),
			"tcpMs":        round2(tcpMs),
			"tlsMs":        round2(tlsMs),
			"ttfbMs":       round2(ttfbMs),
			"transferMs":   round2(transferMs),
			"totalMs":      round2(totalMs),
			"remoteIp":     remoteIP,
			"httpVersion":  resp.Proto,
			"redirectNum":  redirects,
			"sizeDownload": totalRead,
		},
	})
}

type tlsInspectCfg struct {
	Target     string `json:"target"`
	Port       int    `json:"port"`
	SNI        string `json:"sni"`
	TimeoutSec int    `json:"timeoutSec"`
}

func runTLSInspect() error {
	var cfg tlsInspectCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	if cfg.Port <= 0 {
		cfg.Port = 443
	}
	if cfg.SNI == "" {
		cfg.SNI = cfg.Target
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	addr := net.JoinHostPort(cfg.Target, fmt.Sprintf("%d", cfg.Port))
	dialer := &net.Dialer{Timeout: timeout}

	verified := true
	verifyErr := ""
	t0 := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: cfg.SNI,
	})
	if err != nil {
		// Retry without verification to inspect self-signed / expired / mismatched cert chain
		verified = false
		verifyErr = err.Error()
		t0 = time.Now()
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         cfg.SNI,
			InsecureSkipVerify: true,
		})
		if err != nil {
			return writeJSON(map[string]any{
				"engine":      "go_helper",
				"target":      cfg.Target,
				"port":        cfg.Port,
				"sni":         cfg.SNI,
				"verified":    false,
				"verifyError": verifyErr,
				"error":       err.Error(),
			})
		}
	}
	hsMs := round2(time.Since(t0).Seconds() * 1000)
	state := conn.ConnectionState()
	_ = conn.Close()

	verName := "TLS"
	switch state.Version {
	case tls.VersionTLS10:
		verName = "TLSv1.0"
	case tls.VersionTLS11:
		verName = "TLSv1.1"
	case tls.VersionTLS12:
		verName = "TLSv1.2"
	case tls.VersionTLS13:
		verName = "TLSv1.3"
	}

	certs := make([]map[string]any, 0, len(state.PeerCertificates))
	now := time.Now().UTC()
	for _, c := range state.PeerCertificates {
		certs = append(certs, formatX509Cert(c, now))
	}

	return writeJSON(map[string]any{
		"engine":       "go_helper",
		"target":       cfg.Target,
		"port":         cfg.Port,
		"sni":          cfg.SNI,
		"tlsVersion":   verName,
		"cipherSuite":  tls.CipherSuiteName(state.CipherSuite),
		"handshakeMs":  hsMs,
		"verified":     verified,
		"verifyError":  verifyErr,
		"certificates": certs,
	})
}

func formatX509Cert(c *x509.Certificate, now time.Time) map[string]any {
	sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	sans = append(sans, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}
	days := int(c.NotAfter.Sub(now).Hours() / 24)
	return map[string]any{
		"subject":       c.Subject.String(),
		"issuer":        c.Issuer.String(),
		"notBefore":     c.NotBefore.UTC().Format(time.RFC3339),
		"notAfter":      c.NotAfter.UTC().Format(time.RFC3339),
		"daysRemaining": days,
		"expired":       now.After(c.NotAfter),
		"sans":          sans,
		"serial":        c.SerialNumber.Text(16),
		"sigAlg":        c.SignatureAlgorithm.String(),
	}
}
