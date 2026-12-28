package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type sipProbeCfg struct {
	Transport   string            `json:"transport"`   // udp | tcp | tls
	Target      string            `json:"target"`      // host or IP
	Port        int               `json:"port"`        // default 5060 (5061 for tls)
	Method      string            `json:"method"`      // OPTIONS | REGISTER | INVITE | MESSAGE | SUBSCRIBE | CUSTOM
	RequestURI  string            `json:"requestUri"`  // optional sip:...
	FromUser    string            `json:"fromUser"`    // optional caller / device ID
	ToUser      string            `json:"toUser"`      // optional callee / server ID
	Domain      string            `json:"domain"`      // optional SIP domain/realm
	Username    string            `json:"username"`    // optional Digest auth user
	Password    string            `json:"password"`    // optional Digest auth password (stdin only)
	Expires     int               `json:"expires"`     // optional REGISTER Expires
	ContentType string            `json:"contentType"` // optional body content-type
	Body        string            `json:"body"`        // optional body (SDP / GB28181 XML)
	Headers     map[string]string `json:"headers"`     // optional custom headers
	CustomRaw   string            `json:"customRaw"`   // used when method == CUSTOM
	InsecureTLS bool              `json:"insecureTls"`
	TimeoutMs   int               `json:"timeoutMs"`
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func runSIPProbe() error {
	var cfg sipProbeCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport != "tcp" && transport != "tls" {
		transport = "udp"
	}
	port := cfg.Port
	if port <= 0 || port > 65535 {
		if transport == "tls" {
			port = 5061
		} else {
			port = 5060
		}
	}
	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = "OPTIONS"
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = 4 * time.Second
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}

	addr := net.JoinHostPort(cfg.Target, strconv.Itoa(port))
	t0 := time.Now()
	conn, err := dialSIP(transport, addr, cfg.Target, cfg.InsecureTLS, timeout)
	if err != nil {
		return writeJSON(map[string]any{
			"engine":    "go_helper",
			"transport": transport,
			"target":    cfg.Target,
			"port":      port,
			"method":    method,
			"latencyMs": round2(time.Since(t0).Seconds() * 1000),
			"error":     fmt.Sprintf("dial %s://%s: %v", transport, addr, err),
		})
	}
	defer conn.Close()

	localIP, localPort := "127.0.0.1", "5060"
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la != nil {
		localIP = la.IP.String()
		localPort = strconv.Itoa(la.Port)
	} else if la, ok := conn.LocalAddr().(*net.TCPAddr); ok && la != nil {
		localIP = la.IP.String()
		localPort = strconv.Itoa(la.Port)
	}

	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" {
		domain = fmt.Sprintf("%s:%d", cfg.Target, port)
	}
	reqURI := strings.TrimSpace(cfg.RequestURI)
	if reqURI == "" {
		if cfg.ToUser != "" && method != "REGISTER" {
			reqURI = fmt.Sprintf("sip:%s@%s", cfg.ToUser, domain)
		} else {
			reqURI = fmt.Sprintf("sip:%s", domain)
		}
	}
	callID := randHex(10) + "@" + localIP
	fromTag := randHex(6)

	req1 := buildSIPRequest(&cfg, transport, method, reqURI, domain, localIP, localPort, callID, fromTag, 1, "", "")
	respRaw1, rerr := exchangeSIP(conn, transport, req1, timeout)
	if rerr != nil {
		return writeJSON(map[string]any{
			"engine":     "go_helper",
			"transport":  transport,
			"target":     cfg.Target,
			"port":       port,
			"method":     method,
			"requestUri": reqURI,
			"callId":     callID,
			"latencyMs":  round2(time.Since(t0).Seconds() * 1000),
			"requestRaw": req1,
			"error":      rerr.Error(),
		})
	}

	parsed := parseSIPResponse(respRaw1)
	finalReq := req1
	finalRespRaw := respRaw1
	authChallenged := false
	initialStatus := parsed.statusCode

	// Automatic RFC 2617 Digest MD5 response when 401/407 challenge received and credentials provided
	authUser := strings.TrimSpace(cfg.Username)
	if authUser == "" {
		authUser = strings.TrimSpace(cfg.FromUser)
	}
	if method != "CUSTOM" && (parsed.statusCode == 401 || parsed.statusCode == 407) && authUser != "" && cfg.Password != "" {
		chalHdrName := "WWW-Authenticate"
		respHdrName := "Authorization"
		if parsed.statusCode == 407 {
			chalHdrName = "Proxy-Authenticate"
			respHdrName = "Proxy-Authorization"
		}
		if chal := parsed.headerCI(chalHdrName); chal != "" {
			if authVal := buildSIPDigestHeader(chal, authUser, cfg.Password, method, reqURI); authVal != "" {
				authChallenged = true
				req2 := buildSIPRequest(&cfg, transport, method, reqURI, domain, localIP, localPort, callID, fromTag, 2, respHdrName, authVal)
				if respRaw2, err2 := exchangeSIP(conn, transport, req2, timeout); err2 == nil {
					parsed = parseSIPResponse(respRaw2)
					finalReq = req1 + "\r\n--- [Digest Auth Retry (CSeq 2)] ---\r\n" + req2
					finalRespRaw = respRaw1 + "\r\n--- [Final Auth Response] ---\r\n" + respRaw2
				}
			}
		}
	}

	totalMs := round2(time.Since(t0).Seconds() * 1000)
	return writeJSON(map[string]any{
		"engine":         "go_helper",
		"transport":      transport,
		"target":         cfg.Target,
		"port":           port,
		"method":         method,
		"requestUri":     reqURI,
		"statusCode":     parsed.statusCode,
		"statusText":     parsed.statusText,
		"initialStatus":  initialStatus,
		"authChallenged": authChallenged,
		"latencyMs":      totalMs,
		"callId":         parsed.headerCI("Call-ID"),
		"server":         firstNonEmpty(parsed.headerCI("Server"), parsed.headerCI("User-Agent")),
		"allow":          parsed.headerCI("Allow"),
		"supported":      parsed.headerCI("Supported"),
		"headers":        parsed.headers,
		"body":           parsed.body,
		"requestRaw":     finalReq,
		"responseRaw":    finalRespRaw,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func dialSIP(transport, addr, serverName string, insecure bool, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	switch transport {
	case "tls":
		return tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: insecure,
		})
	case "tcp":
		return dialer.Dial("tcp", addr)
	default:
		return dialer.Dial("udp", addr)
	}
}

func buildSIPRequest(cfg *sipProbeCfg, transport, method, reqURI, domain, localIP, localPort, callID, fromTag string, cseq int, authHdrName, authHdrVal string) string {
	if method == "CUSTOM" && strings.TrimSpace(cfg.CustomRaw) != "" {
		raw := strings.ReplaceAll(cfg.CustomRaw, "\r\n", "\n")
		raw = strings.ReplaceAll(raw, "\n", "\r\n")
		if !strings.HasSuffix(raw, "\r\n\r\n") && !strings.Contains(raw, "\r\n\r\n") {
			raw += "\r\n\r\n"
		}
		return raw
	}

	protoUpper := strings.ToUpper(transport)
	branch := "z9hG4bK" + randHex(8)
	fromUser := strings.TrimSpace(cfg.FromUser)
	if fromUser == "" {
		fromUser = strings.TrimSpace(cfg.Username)
	}
	if fromUser == "" {
		fromUser = "webops"
	}
	toUser := strings.TrimSpace(cfg.ToUser)
	if toUser == "" {
		toUser = fromUser
	}

	fromURI := fmt.Sprintf("sip:%s@%s", fromUser, domain)
	toURI := fmt.Sprintf("sip:%s@%s", toUser, domain)
	contactURI := fmt.Sprintf("<sip:%s@%s:%s;transport=%s>", fromUser, localIP, localPort, strings.ToLower(transport))

	body := cfg.Body
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %s SIP/2.0\r\n", method, reqURI))
	sb.WriteString(fmt.Sprintf("Via: SIP/2.0/%s %s:%s;rport;branch=%s\r\n", protoUpper, localIP, localPort, branch))
	sb.WriteString("Max-Forwards: 70\r\n")
	sb.WriteString(fmt.Sprintf("From: <%s>;tag=%s\r\n", fromURI, fromTag))
	sb.WriteString(fmt.Sprintf("To: <%s>\r\n", toURI))
	sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", callID))
	sb.WriteString(fmt.Sprintf("CSeq: %d %s\r\n", cseq, method))
	sb.WriteString(fmt.Sprintf("Contact: %s\r\n", contactURI))
	if method == "REGISTER" {
		exp := cfg.Expires
		if exp <= 0 {
			exp = 3600
		}
		sb.WriteString(fmt.Sprintf("Expires: %d\r\n", exp))
	}
	sb.WriteString("User-Agent: WebOps-NetDebug/1.0\r\n")
	if authHdrName != "" && authHdrVal != "" {
		sb.WriteString(fmt.Sprintf("%s: %s\r\n", authHdrName, authHdrVal))
	}
	for k, v := range cfg.Headers {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k+v, "\r\n") {
			continue
		}
		sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, strings.TrimSpace(v)))
	}
	if len(body) > 0 {
		ct := strings.TrimSpace(cfg.ContentType)
		if ct == "" {
			if strings.HasPrefix(strings.TrimSpace(body), "<") {
				ct = "Application/MANSCDP+xml"
			} else if strings.HasPrefix(strings.TrimSpace(body), "v=0") {
				ct = "application/sdp"
			} else {
				ct = "text/plain"
			}
		}
		sb.WriteString(fmt.Sprintf("Content-Type: %s\r\n", ct))
	}
	sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)))
	if len(body) > 0 {
		sb.WriteString(body)
	}
	return sb.String()
}

func exchangeSIP(conn net.Conn, transport, req string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte(req)); err != nil {
		return "", fmt.Errorf("send SIP request: %w", err)
	}

	buf := make([]byte, 65535)
	if transport == "udp" {
		// Ignore provisional 100 Trying if a final response arrives quickly
		var lastResp string
		for time.Now().Before(deadline) {
			n, err := conn.Read(buf)
			if err != nil {
				if lastResp != "" {
					return lastResp, nil
				}
				return "", fmt.Errorf("read SIP UDP response: %w", err)
			}
			msg := string(buf[:n])
			lastResp = msg
			p := parseSIPResponse(msg)
			if p.statusCode >= 200 || p.statusCode == 0 {
				return msg, nil
			}
			// Got 1xx provisional, wait briefly for final response
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		}
		if lastResp != "" {
			return lastResp, nil
		}
		return "", fmt.Errorf("SIP UDP response timeout")
	}

	// TCP / TLS stream: read until full headers + Content-Length body received
	var acc []byte
	for time.Now().Before(deadline) {
		n, err := conn.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if complete, msg := extractCompleteSIPMessage(acc); complete {
				p := parseSIPResponse(msg)
				if p.statusCode >= 200 || p.statusCode == 0 {
					return msg, nil
				}
				// Provisional 1xx: trim and wait for final response
				acc = acc[len(msg):]
				_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				continue
			}
		}
		if err != nil {
			if len(acc) > 0 {
				return string(acc), nil
			}
			return "", fmt.Errorf("read SIP %s response: %w", transport, err)
		}
	}
	if len(acc) > 0 {
		return string(acc), nil
	}
	return "", fmt.Errorf("SIP %s response timeout", transport)
}

func extractCompleteSIPMessage(data []byte) (bool, string) {
	s := string(data)
	idx := strings.Index(s, "\r\n\r\n")
	sepLen := 4
	if idx < 0 {
		idx = strings.Index(s, "\n\n")
		sepLen = 2
	}
	if idx < 0 {
		return false, ""
	}
	hdrs := s[:idx]
	contentLen := 0
	for _, ln := range strings.Split(strings.ReplaceAll(hdrs, "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "content-length" || kl == "l" {
				contentLen, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
	}
	need := idx + sepLen + contentLen
	if len(s) >= need {
		return true, s[:need]
	}
	return false, ""
}

type parsedSIPResp struct {
	statusCode int
	statusText string
	headers    map[string]string
	body       string
}

func (p *parsedSIPResp) headerCI(name string) string {
	for k, v := range p.headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func parseSIPResponse(raw string) parsedSIPResp {
	res := parsedSIPResp{headers: make(map[string]string)}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	hdrPart, bodyPart, hasBody := strings.Cut(norm, "\n\n")
	if hasBody {
		res.body = bodyPart
	}
	lines := strings.Split(hdrPart, "\n")
	if len(lines) > 0 {
		parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
		if len(parts) >= 2 && strings.HasPrefix(strings.ToUpper(parts[0]), "SIP/") {
			res.statusCode, _ = strconv.Atoi(parts[1])
			if len(parts) >= 3 {
				res.statusText = strings.TrimSpace(parts[2])
			}
		}
	}
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" {
				if prev, exists := res.headers[k]; exists {
					res.headers[k] = prev + ", " + v
				} else {
					res.headers[k] = v
				}
			}
		}
	}
	return res
}

func parseDigestParams(chal string) map[string]string {
	out := make(map[string]string)
	s := strings.TrimSpace(chal)
	if len(s) >= 6 && strings.EqualFold(s[:6], "Digest") {
		s = strings.TrimSpace(s[6:])
	}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,\t")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimSpace(s[eq+1:])
		var val string
		if len(s) > 0 && s[0] == '"' {
			s = s[1:]
			end := strings.IndexByte(s, '"')
			if end < 0 {
				val = s
				s = ""
			} else {
				val = s[:end]
				s = s[end+1:]
			}
		} else {
			comma := strings.IndexByte(s, ',')
			if comma < 0 {
				val = strings.TrimSpace(s)
				s = ""
			} else {
				val = strings.TrimSpace(s[:comma])
				s = s[comma+1:]
			}
		}
		out[key] = val
	}
	return out
}

func buildSIPDigestHeader(chal, username, password, method, uri string) string {
	params := parseDigestParams(chal)
	realm := params["realm"]
	nonce := params["nonce"]
	if realm == "" || nonce == "" {
		return ""
	}
	ha1 := md5Hex(fmt.Sprintf("%s:%s:%s", username, realm, password))
	ha2 := md5Hex(fmt.Sprintf("%s:%s", method, uri))

	qop := params["qop"]
	var resp string
	var extras string
	if strings.Contains(qop, "auth") {
		nc := "00000001"
		cnonce := randHex(8)
		resp = md5Hex(fmt.Sprintf("%s:%s:%s:%s:auth:%s", ha1, nonce, nc, cnonce, ha2))
		extras = fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	} else {
		resp = md5Hex(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
	}
	if op := params["opaque"]; op != "" {
		extras += fmt.Sprintf(`, opaque="%s"`, op)
	}
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5%s`,
		username, realm, nonce, uri, resp, extras)
}
