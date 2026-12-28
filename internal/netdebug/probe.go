package netdebug

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

// ---- 1. HTTP/HTTPS Probe with Full Timing Waterfall (embedded Go helper -> curl fallback) ----

func (m *Manager) ProbeHTTP(ctx context.Context, host *model.Host, req HTTPProbeRequest) (*HTTPProbeResult, error) {
	rawURL := strings.TrimSpace(req.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid URL (must start with http:// or https://)")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	default:
		return nil, fmt.Errorf("unsupported HTTP method: %s", method)
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	if timeoutSec > 60 {
		timeoutSec = 60
	}

	// Build equivalent curl command for user copy/export
	curlArgs := []string{"curl", "-i", "-sS", "-X", shellQuote(method), "--max-time", strconv.Itoa(timeoutSec)}
	if req.FollowRedirects {
		curlArgs = append(curlArgs, "-L")
	}
	if req.InsecureTLS {
		curlArgs = append(curlArgs, "-k")
	}
	if strings.TrimSpace(req.ProxyURL) != "" {
		if pu, perr := url.Parse(strings.TrimSpace(req.ProxyURL)); perr != nil || pu.Host == "" {
			return nil, fmt.Errorf("invalid proxy URL")
		}
		curlArgs = append(curlArgs, "-x", shellQuote(strings.TrimSpace(req.ProxyURL)))
	}
	if strings.TrimSpace(req.ResolveOverride) != "" {
		if strings.ContainsAny(req.ResolveOverride, "\r\n'\"`;$|&") {
			return nil, fmt.Errorf("invalid resolve override")
		}
		curlArgs = append(curlArgs, "--resolve", shellQuote(strings.TrimSpace(req.ResolveOverride)))
	}
	for k, v := range req.Headers {
		if strings.ContainsAny(k+v, "\r\n") {
			return nil, fmt.Errorf("invalid header characters")
		}
		curlArgs = append(curlArgs, "-H", shellQuote(k+": "+v))
	}
	displayCurl := strings.Join(curlArgs, " ") + " " + shellQuote(rawURL)
	if req.Body != "" {
		displayCurl += " --data-raw " + shellQuote(req.Body)
	}

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+10)*time.Second)
	defer cancel()

	// Priority 1: Embedded pure-Go nethelper (uniform behavior, zero curl/python3 dependency)
	if stdout, used, herr := m.execHelperJSON(pctx, host, "http", map[string]any{
		"method":          method,
		"url":             rawURL,
		"headers":         req.Headers,
		"body":            req.Body,
		"timeoutSec":      timeoutSec,
		"followRedirects": req.FollowRedirects,
		"insecureTls":     req.InsecureTLS,
		"proxyUrl":        strings.TrimSpace(req.ProxyURL),
		"resolveOverride": strings.TrimSpace(req.ResolveOverride),
	}); used {
		if herr != nil {
			return nil, herr
		}
		var res HTTPProbeResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
			return nil, fmt.Errorf("parse go_helper HTTP result: %w", err)
		}
		res.Engine = "go_helper"
		res.CurlCommand = displayCurl
		return &res, nil
	}

	// Fallback (exotic architectures without embedded Go helper): curl
	bodyB64 := base64.StdEncoding.EncodeToString([]byte(req.Body))

	// Use temp dir with trap cleanup for response headers & body
	curlExec := strings.Join(curlArgs[1:], " ")
	if req.Body != "" {
		curlExec += ` --data-binary @"$__d/req_body"`
	}
	remoteScript := fmt.Sprintf(`
__d=$(umask 077 && mktemp -d /tmp/.webops-http.XXXXXX)
trap 'rm -rf "$__d"' EXIT INT TERM
if command -v curl >/dev/null 2>&1; then
  echo "ENGINE=curl"
  printf '%%s' %s | base64 -d > "$__d/req_body" 2>/dev/null || true
  curl_out=$(curl %s -D "$__d/hdrs" -o "$__d/body" -w '{"statusCode":%%{http_code},"dns":%%{time_namelookup},"tcp":%%{time_connect},"tls":%%{time_appconnect},"ttfb":%%{time_starttransfer},"total":%%{time_total},"remoteIp":"%%{remote_ip}","httpVersion":"%%{http_version}","redirects":%%{num_redirects},"size":%%{size_download}}' %s 2>"$__d/err")
  rc=$?
  echo "===RC==="
  echo "$rc"
  echo "===ERR==="
  cat "$__d/err"
  echo "===TIMING==="
  printf '%%s\n' "$curl_out"
  echo "===HEADERS==="
  cat "$__d/hdrs" 2>/dev/null || true
  echo "===BODY==="
  head -c 262144 "$__d/body" 2>/dev/null | base64 -w 0 2>/dev/null || head -c 262144 "$__d/body" 2>/dev/null | base64 | tr -d '\n'
  echo ""
  echo "===BODY_SIZE==="
  wc -c < "$__d/body" 2>/dev/null || echo 0
else
  echo "ERROR: neither embedded Go helper nor curl available on host" >&2
  exit 127
fi
`, shellQuote(bodyB64), curlExec, shellQuote(rawURL))

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, remoteScript, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("HTTP probe failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		lines = lines[1:]
	}
	rest := strings.Join(lines, "\n")

	sec := splitDebugSections(rest)
	var t struct {
		StatusCode  int     `json:"statusCode"`
		DNS         float64 `json:"dns"`
		TCP         float64 `json:"tcp"`
		TLS         float64 `json:"tls"`
		TTFB        float64 `json:"ttfb"`
		Total       float64 `json:"total"`
		RemoteIP    string  `json:"remoteIp"`
		HTTPVersion string  `json:"httpVersion"`
		Redirects   int     `json:"redirects"`
		Size        int64   `json:"size"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(sec["TIMING"])), &t)

	dnsMs := t.DNS * 1000
	tcpMs := maxFloat(0, (t.TCP-t.DNS)*1000)
	tlsMs := 0.0
	afterConn := t.TCP
	if t.TLS > 0 {
		tlsMs = maxFloat(0, (t.TLS-t.TCP)*1000)
		afterConn = t.TLS
	}
	ttfbMs := maxFloat(0, (t.TTFB-afterConn)*1000)
	transferMs := maxFloat(0, (t.Total-t.TTFB)*1000)

	rawHdrs := sec["HEADERS"]
	// If redirects occurred, take last HTTP response header block
	blocks := strings.Split(strings.ReplaceAll(rawHdrs, "\r\n", "\n"), "\n\n")
	lastBlock := ""
	for i := len(blocks) - 1; i >= 0; i-- {
		if strings.TrimSpace(blocks[i]) != "" {
			lastBlock = strings.TrimSpace(blocks[i])
			break
		}
	}
	hdrMap := make(map[string]string)
	statusText := ""
	for i, ln := range strings.Split(lastBlock, "\n") {
		if i == 0 {
			parts := strings.SplitN(strings.TrimSpace(ln), " ", 3)
			if len(parts) == 3 {
				statusText = parts[2]
			}
			continue
		}
		if k, v, ok := strings.Cut(ln, ":"); ok {
			hdrMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	bodyBytes, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(sec["BODY"]))
	bodySize, _ := strconv.ParseInt(strings.TrimSpace(sec["BODY_SIZE"]), 10, 64)

	res := &HTTPProbeResult{
		Engine:      "curl",
		StatusCode:  t.StatusCode,
		StatusText:  statusText,
		Headers:     hdrMap,
		RawHeaders:  rawHdrs,
		Body:        string(bodyBytes),
		BodyTrunc:   bodySize > 262144,
		CurlCommand: displayCurl,
		Error:       strings.TrimSpace(sec["ERR"]),
		Timing: HTTPTiming{
			DNSMs:        round2(dnsMs),
			TCPMs:        round2(tcpMs),
			TLSMs:        round2(tlsMs),
			TTFBMs:       round2(ttfbMs),
			TransferMs:   round2(transferMs),
			TotalMs:      round2(t.Total * 1000),
			RemoteIP:     t.RemoteIP,
			HTTPVersion:  t.HTTPVersion,
			RedirectNum:  t.Redirects,
			SizeDownload: t.Size,
		},
	}
	return res, nil
}

// ---- 2. TLS/SSL Certificate & Handshake Inspector (embedded Go helper -> openssl fallback) ----

func (m *Manager) InspectTLS(ctx context.Context, host *model.Host, req TLSInspectRequest) (*TLSInspectResult, error) {
	target := strings.TrimSpace(req.Target)
	port := req.Port
	if strings.Contains(target, ":") && !strings.HasPrefix(target, "[") {
		if h, pStr, ok := strings.Cut(target, ":"); ok {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
				target = h
				if port == 0 {
					port = p
				}
			}
		}
	}
	target, err := ValidateTargetHost(target)
	if err != nil {
		return nil, err
	}
	if port <= 0 || port > 65535 {
		port = 443
	}
	sni := strings.TrimSpace(req.ServerName)
	if sni == "" {
		sni = target
	}
	if _, err := ValidateTargetHost(sni); err != nil {
		return nil, fmt.Errorf("invalid SNI: %w", err)
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	if timeoutSec > 30 {
		timeoutSec = 30
	}

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+8)*time.Second)
	defer cancel()

	// Priority 1: Embedded pure-Go nethelper (full x509 chain, SANs, daysRemaining, zero openssl/python3 dependency)
	if stdout, used, herr := m.execHelperJSON(pctx, host, "tls", map[string]any{
		"target":     target,
		"port":       port,
		"sni":        sni,
		"timeoutSec": timeoutSec,
	}); used {
		if herr != nil {
			return nil, herr
		}
		var res TLSInspectResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
			return nil, fmt.Errorf("parse go_helper TLS result: %w", err)
		}
		res.Engine = "go_helper"
		return &res, nil
	}

	// Fallback (exotic architectures without embedded Go helper): openssl
	script := fmt.Sprintf(`
if command -v openssl >/dev/null 2>&1; then
  echo "ENGINE=openssl"
  t0=$(date +%%s%%3N 2>/dev/null || echo 0)
  out=$(echo | timeout %d openssl s_client -connect %s:%d -servername %s -showcerts 2>&1)
  t1=$(date +%%s%%3N 2>/dev/null || echo 0)
  echo "===HS_MS==="
  echo "$((t1 - t0))"
  echo "===SCLIENT==="
  printf '%%s\n' "$out"
  echo "===LEAF_X509==="
  printf '%%s\n' "$out" | openssl x509 -noout -subject -issuer -dates -serial -ext subjectAltName 2>/dev/null || true
else
  echo "ERROR: neither embedded Go helper nor openssl available on host" >&2
  exit 127
fi
`, timeoutSec, shellQuote(target), port, shellQuote(sni))

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("TLS inspect failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		lines = lines[1:]
	}
	rest := strings.Join(lines, "\n")

	sec := splitDebugSections(rest)
	hsMs, _ := strconv.ParseFloat(strings.TrimSpace(sec["HS_MS"]), 64)
	sclient := sec["SCLIENT"]
	x509Txt := sec["LEAF_X509"]

	res := &TLSInspectResult{
		Engine:       "openssl",
		Target:       target,
		Port:         port,
		SNI:          sni,
		HandshakeMs:  hsMs,
		Certificates: []TLSCertInfo{},
	}

	for _, ln := range strings.Split(sclient, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "Protocol  :") || strings.HasPrefix(trim, "Protocol:") {
			_, v, _ := strings.Cut(trim, ":")
			res.TLSVersion = strings.TrimSpace(v)
		} else if strings.HasPrefix(trim, "Cipher    :") || strings.HasPrefix(trim, "Cipher:") {
			_, v, _ := strings.Cut(trim, ":")
			res.CipherSuite = strings.TrimSpace(v)
		} else if strings.HasPrefix(trim, "New, TLSv") {
			parts := strings.Split(trim, ",")
			if len(parts) >= 2 && res.TLSVersion == "" {
				res.TLSVersion = strings.TrimSpace(parts[1])
			}
			if len(parts) >= 3 && res.CipherSuite == "" {
				res.CipherSuite = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[2]), "Cipher is "))
			}
		} else if strings.HasPrefix(trim, "Verify return code:") {
			if strings.Contains(trim, "0 (ok)") {
				res.Verified = true
			} else {
				res.Verified = false
				res.VerifyError = trim
			}
		}
	}

	if strings.TrimSpace(x509Txt) != "" {
		cert := TLSCertInfo{SANs: []string{}}
		for _, ln := range strings.Split(x509Txt, "\n") {
			trim := strings.TrimSpace(ln)
			switch {
			case strings.HasPrefix(trim, "subject="):
				cert.Subject = strings.TrimSpace(strings.TrimPrefix(trim, "subject="))
			case strings.HasPrefix(trim, "issuer="):
				cert.Issuer = strings.TrimSpace(strings.TrimPrefix(trim, "issuer="))
			case strings.HasPrefix(trim, "notBefore="):
				cert.NotBefore = strings.TrimSpace(strings.TrimPrefix(trim, "notBefore="))
			case strings.HasPrefix(trim, "notAfter="):
				cert.NotAfter = strings.TrimSpace(strings.TrimPrefix(trim, "notAfter="))
				if dt, err := parseOpenSSLDate(cert.NotAfter); err == nil {
					delta := time.Until(dt)
					cert.DaysRemaining = int(delta.Hours() / 24)
					cert.Expired = delta < 0
				}
			case strings.HasPrefix(trim, "serial="):
				cert.Serial = strings.TrimSpace(strings.TrimPrefix(trim, "serial="))
			case strings.Contains(trim, "DNS:") || strings.Contains(trim, "IP Address:"):
				for _, p := range strings.Split(trim, ",") {
					p = strings.TrimSpace(p)
					p = strings.TrimPrefix(p, "DNS:")
					p = strings.TrimPrefix(p, "IP Address:")
					if p != "" {
						cert.SANs = append(cert.SANs, p)
					}
				}
			}
		}
		res.Certificates = append(res.Certificates, cert)
	} else if res.TLSVersion == "" {
		res.Error = strings.TrimSpace(sclient)
	}

	return res, nil
}

func parseOpenSSLDate(raw string) (time.Time, error) {
	layouts := []string{
		"Jan _2 15:04:05 2006 MST",
		"Jan 02 15:04:05 2006 MST",
		time.RFC1123,
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparsed date")
}

// ---- 3. DNS Diagnostics (embedded Go RFC 1035 wire client + iterative trace -> dig/getent fallback) ----

func (m *Manager) ProbeDNS(ctx context.Context, host *model.Host, req DNSProbeRequest) (*DNSProbeResult, error) {
	domain, err := ValidateDomain(req.Domain)
	if err != nil {
		return nil, err
	}
	rtype := strings.ToUpper(strings.TrimSpace(req.RecordType))
	if rtype == "" {
		rtype = "A"
	}
	switch rtype {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "SRV", "PTR", "ANY":
	default:
		return nil, fmt.Errorf("unsupported DNS record type: %s", rtype)
	}
	server := strings.TrimSpace(strings.TrimPrefix(req.Server, "@"))
	if server != "" {
		if err := ValidateIPOrHost(server); err != nil {
			return nil, fmt.Errorf("invalid DNS server: %w", err)
		}
	}

	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	// Priority 1: Embedded pure-Go RFC 1035 DNS client (supports both standard queries and iterative +trace!)
	if stdout, used, herr := m.execHelperJSON(pctx, host, "dns", map[string]any{
		"domain":     domain,
		"recordType": rtype,
		"server":     server,
		"useTcp":     req.UseTCP,
		"trace":      req.Trace,
	}); used {
		if herr != nil {
			return nil, herr
		}
		var res DNSProbeResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
			return nil, fmt.Errorf("parse go_helper DNS result: %w", err)
		}
		res.Engine = "go_helper"
		return &res, nil
	}

	digArgs := []string{"dig", "+time=4", "+tries=1"}
	if server != "" {
		digArgs = append(digArgs, "@"+shellQuote(server))
	}
	digArgs = append(digArgs, shellQuote(domain), shellQuote(rtype))
	if req.UseTCP {
		digArgs = append(digArgs, "+tcp")
	}
	if req.Trace {
		digArgs = append(digArgs, "+trace")
	}

	script := fmt.Sprintf(`
if command -v dig >/dev/null 2>&1; then
  echo "ENGINE=dig"
  %s 2>&1
elif command -v getent >/dev/null 2>&1; then
  echo "ENGINE=getent"
  getent ahosts %s 2>&1
else
  echo "ERROR: neither embedded Go helper, dig, nor getent available on host" >&2
  exit 127
fi
`, strings.Join(digArgs, " "), shellQuote(domain))

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("DNS probe failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	engine := "dig"
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	body := strings.TrimSpace(strings.Join(lines, "\n"))

	res := &DNSProbeResult{
		Engine:    engine,
		Domain:    domain,
		Type:      rtype,
		Server:    server,
		Records:   []DNSRecord{},
		RawOutput: body,
	}

	if engine == "dig" {
		inAnswer := false
		for _, ln := range lines {
			trim := strings.TrimSpace(ln)
			if strings.Contains(trim, "status:") {
				if idx := strings.Index(trim, "status:"); idx >= 0 {
					part := strings.TrimSpace(trim[idx+7:])
					if c := strings.IndexByte(part, ','); c >= 0 {
						part = part[:c]
					}
					res.Status = strings.TrimSpace(part)
				}
			}
			if strings.HasPrefix(trim, ";; Query time:") {
				f := strings.Fields(trim)
				if len(f) >= 4 {
					res.LatencyMs, _ = strconv.ParseFloat(f[3], 64)
				}
			}
			if strings.HasPrefix(trim, ";; SERVER:") && res.Server == "" {
				f := strings.Fields(trim)
				if len(f) >= 3 {
					res.Server = strings.Split(f[2], "#")[0]
				}
			}
			if strings.HasPrefix(trim, ";; ANSWER SECTION:") {
				inAnswer = true
				continue
			}
			if inAnswer {
				if trim == "" || strings.HasPrefix(trim, ";;") {
					inAnswer = false
					continue
				}
				f := strings.Fields(trim)
				if len(f) >= 5 {
					ttl, _ := strconv.Atoi(f[1])
					res.Records = append(res.Records, DNSRecord{
						Name:  strings.TrimSuffix(f[0], "."),
						TTL:   ttl,
						Class: f[2],
						Type:  f[3],
						Value: strings.Join(f[4:], " "),
					})
				}
			}
		}
	} else {
		// getent fallback
		seen := make(map[string]bool)
		for _, ln := range lines {
			f := strings.Fields(ln)
			if len(f) >= 1 && !seen[f[0]] {
				seen[f[0]] = true
				rt := "A"
				if strings.Contains(f[0], ":") {
					rt = "AAAA"
				}
				res.Records = append(res.Records, DNSRecord{Name: domain, Class: "IN", Type: rt, Value: f[0]})
			}
		}
		if len(res.Records) > 0 {
			res.Status = "NOERROR"
		}
	}
	return res, nil
}

// ---- 4. Raw TCP / UDP / WebSocket Payload Tester (embedded Go helper -> nc fallback) ----

func (m *Manager) ProbeRawSocket(ctx context.Context, host *model.Host, req RawSocketProbeRequest) (*RawSocketProbeResult, error) {
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "tcp" && proto != "udp" && proto != "ws" {
		return nil, fmt.Errorf("protocol must be tcp, udp, or ws")
	}
	target := strings.TrimSpace(req.Target)
	if proto == "ws" {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
			return nil, fmt.Errorf("WebSocket target must start with ws:// or wss://")
		}
	} else {
		var err error
		target, err = ValidateTargetHost(target)
		if err != nil {
			return nil, err
		}
		if req.Port < 1 || req.Port > 65535 {
			return nil, fmt.Errorf("invalid port: %d", req.Port)
		}
	}

	var payloadBytes []byte
	if strings.EqualFold(req.Encoding, "hex") {
		cleanHex := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(req.Payload), " ", ""), "\n", "")
		var err error
		payloadBytes, err = hex.DecodeString(cleanHex)
		if err != nil {
			return nil, fmt.Errorf("invalid hex payload: %w", err)
		}
	} else {
		p := req.Payload
		if req.AppendCRLF && p != "" && !strings.HasSuffix(p, "\r\n") {
			p += "\r\n"
		}
		payloadBytes = []byte(p)
	}

	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	if timeoutMs > 30000 {
		timeoutMs = 30000
	}

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs/1000+12)*time.Second)
	defer cancel()

	rawCfg := map[string]any{
		"protocol":     proto,
		"target":       target,
		"port":         req.Port,
		"payloadB64":   base64.StdEncoding.EncodeToString(payloadBytes),
		"timeoutMs":    timeoutMs,
		"maxReadBytes": req.MaxReadBytes,
		"useTls":       req.UseTLS,
		"insecureTls":  req.InsecureTLS,
	}

	// Priority 1: Embedded pure-Go nethelper (TCP/TLS/UDP/WebSocket, zero python3/nc dependency)
	if stdout, used, herr := m.execHelperJSON(pctx, host, "raw", rawCfg); used {
		if herr != nil {
			return nil, herr
		}
		var res RawSocketProbeResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
			return nil, fmt.Errorf("parse go_helper raw result: %w", err)
		}
		res.Engine = "go_helper"
		return &res, nil
	}

	// Fallback (exotic architectures without embedded Go helper): nc
	script := fmt.Sprintf(`
if command -v nc >/dev/null 2>&1 && [ %s != "ws" ]; then
  echo "ENGINE=nc"
  printf '%%s' %s | base64 -d | nc %s -w %d %s %d | base64 -w 0 2>/dev/null || true
else
  echo "ERROR: neither embedded Go helper nor nc available on host" >&2
  exit 127
fi
`, shellQuote(proto),
		shellQuote(base64.StdEncoding.EncodeToString(payloadBytes)),
		map[bool]string{true: "-u", false: ""}[proto == "udp"],
		(timeoutMs+999)/1000, shellQuote(target), req.Port)

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("protocol probe failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		lines = lines[1:]
	}
	body := strings.TrimSpace(strings.Join(lines, "\n"))

	rawResp, _ := base64.StdEncoding.DecodeString(body)
	return &RawSocketProbeResult{
		Engine:       "nc",
		Protocol:     proto,
		Connected:    runErr == nil,
		BytesSent:    len(payloadBytes),
		BytesRecv:    len(rawResp),
		ResponseText: string(rawResp),
		ResponseHex:  hex.EncodeToString(rawResp),
		Error:        strings.TrimSpace(stderr),
	}, nil
}

// ---- 5. SIP Signaling Probe (UDP / TCP / TLS, OPTIONS/REGISTER/INVITE/MESSAGE/CUSTOM, Digest MD5) ----

func (m *Manager) ProbeSIP(ctx context.Context, host *model.Host, req SIPProbeRequest) (*SIPProbeResult, error) {
	target, err := ValidateTargetHost(req.Target)
	if err != nil {
		return nil, err
	}
	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	if transport == "" {
		transport = "udp"
	}
	switch transport {
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("unsupported SIP transport: %s (expected udp, tcp, or tls)", transport)
	}
	port := req.Port
	if port <= 0 || port > 65535 {
		if transport == "tls" {
			port = 5061
		} else {
			port = 5060
		}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "OPTIONS"
	}
	switch method {
	case "OPTIONS", "REGISTER", "INVITE", "MESSAGE", "SUBSCRIBE", "CUSTOM":
	default:
		return nil, fmt.Errorf("unsupported SIP method: %s", method)
	}
	for k, v := range req.Headers {
		if strings.ContainsAny(k+v, "\r\n") {
			return nil, fmt.Errorf("invalid SIP header characters")
		}
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs > 30000 {
		timeoutMs = 30000
	}

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs/1000+12)*time.Second)
	defer cancel()

	sipCfg := map[string]any{
		"transport":   transport,
		"target":      target,
		"port":        port,
		"method":      method,
		"requestUri":  strings.TrimSpace(req.RequestURI),
		"fromUser":    strings.TrimSpace(req.FromUser),
		"toUser":      strings.TrimSpace(req.ToUser),
		"domain":      strings.TrimSpace(req.Domain),
		"username":    strings.TrimSpace(req.Username),
		"password":    req.Password,
		"expires":     req.Expires,
		"contentType": strings.TrimSpace(req.ContentType),
		"body":        req.Body,
		"headers":     req.Headers,
		"customRaw":   req.CustomRaw,
		"insecureTls": req.InsecureTLS,
		"timeoutMs":   timeoutMs,
	}

	stdout, used, herr := m.execHelperJSON(pctx, host, "sip", sipCfg)
	if !used {
		return nil, fmt.Errorf("SIP probe requires the embedded Go nethelper (host architecture not supported or helper unavailable)")
	}
	if herr != nil {
		return nil, herr
	}
	var res SIPProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
		return nil, fmt.Errorf("parse go_helper SIP result: %w", err)
	}
	res.Engine = "go_helper"
	return &res, nil
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100.0
}
