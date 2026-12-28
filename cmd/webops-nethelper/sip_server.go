package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type sipServerCfg struct {
	Transport    string `json:"transport"`    // udp | tcp
	BindAddr     string `json:"bindAddr"`     // default 0.0.0.0
	Port         int    `json:"port"`         // default 5060
	DurationSec  int    `json:"durationSec"`  // default 120, max 600
	ServerID     string `json:"serverId"`     // optional 20-digit GB28181 SIP Server ID (e.g. 34020000002000000001)
	Realm        string `json:"realm"`        // default first 10 chars of ServerID or 3402000000
	ServerHeader string `json:"serverHeader"` // default WebOps-SIP-Server/1.0
	RequireAuth  bool   `json:"requireAuth"`  // challenge REGISTER/INVITE with 401 Digest MD5
	Username     string `json:"username"`     // optional expected Digest username
	Password     string `json:"password"`     // optional Digest password
	ResponseCode int    `json:"responseCode"` // default 200
	ResponseBody string `json:"responseBody"` // optional body
	ContentType  string `json:"contentType"`  // optional Content-Type
}

type sipServerMsgEvent struct {
	Seq         int64  `json:"seq"`
	Timestamp   string `json:"timestamp"`
	RemoteAddr  string `json:"remoteAddr"`
	Transport   string `json:"transport"`
	Method      string `json:"method"`
	RequestURI  string `json:"requestUri"`
	From        string `json:"from"`
	To          string `json:"to"`
	CallID      string `json:"callId"`
	CSeq        string `json:"cseq"`
	UserAgent   string `json:"userAgent,omitempty"`
	AuthStatus  string `json:"authStatus"` // none | challenged | authenticated | failed
	StatusCode  int    `json:"statusCode"`
	StatusText  string `json:"statusText"`
	RequestRaw  string `json:"requestRaw"`
	ResponseRaw string `json:"responseRaw,omitempty"`
}

type parsedSIPRequest struct {
	method     string
	requestURI string
	version    string
	vias       []string
	headers    map[string]string
	body       string
}

func (p *parsedSIPRequest) headerCI(name string) string {
	for k, v := range p.headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func parseSIPRequest(raw string) parsedSIPRequest {
	res := parsedSIPRequest{headers: make(map[string]string)}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	hdrPart, bodyPart, hasBody := strings.Cut(norm, "\n\n")
	if hasBody {
		res.body = bodyPart
	}
	lines := strings.Split(hdrPart, "\n")
	if len(lines) > 0 {
		parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
		if len(parts) >= 2 {
			res.method = strings.ToUpper(strings.TrimSpace(parts[0]))
			res.requestURI = strings.TrimSpace(parts[1])
		}
		if len(parts) >= 3 {
			res.version = strings.TrimSpace(parts[2])
		}
	}
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k == "" {
				continue
			}
			if strings.EqualFold(k, "Via") || strings.EqualFold(k, "v") {
				res.vias = append(res.vias, v)
			}
			if prev, exists := res.headers[k]; exists {
				res.headers[k] = prev + ", " + v
			} else {
				res.headers[k] = v
			}
		}
	}
	return res
}

func sipReasonPhrase(code int) string {
	switch code {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 407:
		return "Proxy Authentication Required"
	case 480:
		return "Temporarily Unavailable"
	case 486:
		return "Busy Here"
	case 500:
		return "Server Internal Error"
	case 503:
		return "Service Unavailable"
	default:
		return "Response"
	}
}

type sipServerRuntime struct {
	cfg     sipServerCfg
	seq     atomic.Int64
	nonceMu sync.Mutex
	nonces  map[string]time.Time
	outMu   sync.Mutex
}

func newSIPServerRuntime(cfg sipServerCfg) *sipServerRuntime {
	cfg.ServerID = strings.TrimSpace(cfg.ServerID)
	cfg.Realm = strings.TrimSpace(cfg.Realm)
	if strings.TrimSpace(cfg.BindAddr) == "" {
		cfg.BindAddr = "0.0.0.0"
	}
	if cfg.Port <= 0 {
		cfg.Port = 5060
	}
	if cfg.Realm == "" {
		if len(cfg.ServerID) >= 10 {
			cfg.Realm = cfg.ServerID[:10]
		} else {
			cfg.Realm = "3402000000"
		}
	}
	if cfg.ServerHeader == "" {
		cfg.ServerHeader = "WebOps-SIP-Server/1.0"
	}
	if cfg.ResponseCode < 100 || cfg.ResponseCode > 699 {
		cfg.ResponseCode = 200
	}
	return &sipServerRuntime{
		cfg:    cfg,
		nonces: make(map[string]time.Time),
	}
}

func (s *sipServerRuntime) issueNonce() string {
	n := randHex(12)
	s.nonceMu.Lock()
	// Prune old nonces if map grows
	if len(s.nonces) > 512 {
		cutoff := time.Now().Add(-10 * time.Minute)
		for k, t := range s.nonces {
			if t.Before(cutoff) {
				delete(s.nonces, k)
			}
		}
	}
	s.nonces[n] = time.Now()
	s.nonceMu.Unlock()
	return n
}

func (s *sipServerRuntime) verifyDigestAuth(authHeader, method string) (ok bool, knownNonce bool) {
	params := parseDigestParams(authHeader)
	user := params["username"]
	realm := params["realm"]
	nonce := params["nonce"]
	uri := params["uri"]
	resp := strings.ToLower(params["response"])
	if user == "" || nonce == "" || uri == "" || resp == "" {
		return false, false
	}

	s.nonceMu.Lock()
	_, knownNonce = s.nonces[nonce]
	s.nonceMu.Unlock()
	if !knownNonce {
		return false, false
	}
	if s.cfg.Username != "" && user != s.cfg.Username {
		return false, true
	}
	if realm == "" {
		realm = s.cfg.Realm
	}
	ha1 := md5Hex(fmt.Sprintf("%s:%s:%s", user, realm, s.cfg.Password))
	ha2 := md5Hex(fmt.Sprintf("%s:%s", method, uri))

	var expected string
	qop := strings.ToLower(params["qop"])
	if qop == "auth" || qop == "auth-int" {
		nc := params["nc"]
		cnonce := params["cnonce"]
		expected = md5Hex(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2))
	} else {
		expected = md5Hex(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
	}
	return strings.EqualFold(resp, expected), true
}

func (s *sipServerRuntime) handleIncoming(raw, remoteAddr, transport string) (respRaw string, ev sipServerMsgEvent) {
	req := parseSIPRequest(raw)
	seq := s.seq.Add(1)

	ev = sipServerMsgEvent{
		Seq:        seq,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		RemoteAddr: remoteAddr,
		Transport:  transport,
		Method:     req.method,
		RequestURI: req.requestURI,
		From:       req.headerCI("From"),
		To:         req.headerCI("To"),
		CallID:     req.headerCI("Call-ID"),
		CSeq:       req.headerCI("CSeq"),
		UserAgent:  req.headerCI("User-Agent"),
		AuthStatus: "none",
		RequestRaw: raw,
	}

	// RFC 3261: ACK receives no response
	if req.method == "ACK" || req.method == "" || strings.HasPrefix(req.method, "SIP/") {
		return "", ev
	}

	statusCode := s.cfg.ResponseCode
	statusText := sipReasonPhrase(statusCode)
	var extraHeaders []string

	if s.cfg.RequireAuth && (req.method == "REGISTER" || req.method == "INVITE") {
		authHdr := req.headerCI("Authorization")
		if authHdr == "" {
			statusCode = 401
			statusText = sipReasonPhrase(401)
			ev.AuthStatus = "challenged"
			nonce := s.issueNonce()
			extraHeaders = append(extraHeaders, fmt.Sprintf(`WWW-Authenticate: Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, s.cfg.Realm, nonce))
		} else {
			ok, known := s.verifyDigestAuth(authHdr, req.method)
			if ok {
				ev.AuthStatus = "authenticated"
			} else if !known {
				statusCode = 401
				statusText = sipReasonPhrase(401)
				ev.AuthStatus = "challenged"
				nonce := s.issueNonce()
				extraHeaders = append(extraHeaders, fmt.Sprintf(`WWW-Authenticate: Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth", stale=true`, s.cfg.Realm, nonce))
			} else {
				statusCode = 403
				statusText = sipReasonPhrase(403)
				ev.AuthStatus = "failed"
			}
		}
	}

	// Enrich Via with received/rport from actual remote socket address
	remoteHost, remotePort, _ := net.SplitHostPort(remoteAddr)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("SIP/2.0 %d %s\r\n", statusCode, statusText))
	for i, via := range req.vias {
		v := via
		if i == 0 && remoteHost != "" {
			if !strings.Contains(strings.ToLower(v), ";received=") {
				v += ";received=" + remoteHost
			}
			if remotePort != "" && strings.Contains(strings.ToLower(v), ";rport") && !strings.Contains(strings.ToLower(v), ";rport=") {
				v = strings.Replace(v, ";rport", ";rport="+remotePort, 1)
			}
		}
		sb.WriteString("Via: " + v + "\r\n")
	}
	if from := req.headerCI("From"); from != "" {
		sb.WriteString("From: " + from + "\r\n")
	}
	if to := req.headerCI("To"); to != "" {
		if !strings.Contains(strings.ToLower(to), ";tag=") {
			to += ";tag=" + randHex(6)
		}
		sb.WriteString("To: " + to + "\r\n")
	}
	if cid := req.headerCI("Call-ID"); cid != "" {
		sb.WriteString("Call-ID: " + cid + "\r\n")
	}
	if cseq := req.headerCI("CSeq"); cseq != "" {
		sb.WriteString("CSeq: " + cseq + "\r\n")
	}
	if statusCode == 200 && req.method == "REGISTER" {
		if contact := req.headerCI("Contact"); contact != "" {
			sb.WriteString("Contact: " + contact + "\r\n")
		}
		exp := req.headerCI("Expires")
		if exp == "" {
			exp = "3600"
		}
		sb.WriteString("Expires: " + exp + "\r\n")
		sb.WriteString("Date: " + time.Now().UTC().Format("2006-01-02T15:04:05.000") + "\r\n")
	}
	if req.method == "OPTIONS" && statusCode == 200 {
		if s.cfg.ServerID != "" {
			sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d>\r\n", s.cfg.ServerID, s.cfg.BindAddr, s.cfg.Port))
		}
		sb.WriteString("Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, MESSAGE, SUBSCRIBE\r\n")
		sb.WriteString("Accept: application/sdp, Application/MANSCDP+xml\r\n")
	}
	if req.method == "INVITE" && statusCode == 200 && s.cfg.ServerID != "" {
		sb.WriteString(fmt.Sprintf("Contact: <sip:%s@%s:%d>\r\n", s.cfg.ServerID, s.cfg.BindAddr, s.cfg.Port))
	}
	for _, h := range extraHeaders {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("Server: " + s.cfg.ServerHeader + "\r\n")

	body := ""
	if statusCode >= 200 && statusCode < 300 && s.cfg.ResponseBody != "" {
		body = s.cfg.ResponseBody
		ct := strings.TrimSpace(s.cfg.ContentType)
		if ct == "" {
			if strings.HasPrefix(strings.TrimSpace(body), "v=0") {
				ct = "application/sdp"
			} else if strings.HasPrefix(strings.TrimSpace(body), "<") {
				ct = "Application/MANSCDP+xml"
			} else {
				ct = "text/plain"
			}
		}
		sb.WriteString("Content-Type: " + ct + "\r\n")
	}
	sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)))
	if body != "" {
		sb.WriteString(body)
	}

	respRaw = sb.String()
	ev.StatusCode = statusCode
	ev.StatusText = statusText
	ev.ResponseRaw = respRaw
	return respRaw, ev
}

func (s *sipServerRuntime) emitEvent(ev sipServerMsgEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	s.outMu.Lock()
	fmt.Printf("MSG %s\n", string(b))
	s.outMu.Unlock()
}

func runSIPServer() error {
	var cfg sipServerCfg
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport != "tcp" {
		transport = "udp"
	}
	cfg.Transport = transport
	bindAddr := strings.TrimSpace(cfg.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = 5060
	}
	if cfg.DurationSec <= 0 {
		cfg.DurationSec = 120
	}
	if cfg.DurationSec > 600 {
		cfg.DurationSec = 600
	}

	rt := newSIPServerRuntime(cfg)
	listenAddr := net.JoinHostPort(bindAddr, strconv.Itoa(cfg.Port))
	deadline := time.Now().Add(time.Duration(cfg.DurationSec) * time.Second)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	if transport == "udp" {
		pc, err := net.ListenPacket("udp", listenAddr)
		if err != nil {
			return fmt.Errorf("listen udp %s: %w", listenAddr, err)
		}
		defer pc.Close()

		fmt.Printf("READY udp %s\n", pc.LocalAddr().String())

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
				// Ignore UDP CRLF keepalive pings
				continue
			}
			resp, ev := rt.handleIncoming(raw, from.String(), "udp")
			if resp != "" {
				_, _ = pc.WriteTo([]byte(resp), from)
			}
			rt.emitEvent(ev)
		}
		fmt.Println("DONE")
		return nil
	}

	// TCP SIP Server
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", listenAddr, err)
	}
	defer ln.Close()

	fmt.Printf("READY tcp %s\n", ln.Addr().String())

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
						// Strip leading CRLF keepalives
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
						rt.emitEvent(ev)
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
