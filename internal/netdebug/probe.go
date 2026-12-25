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

// ---- 1. HTTP/HTTPS Probe with Full Timing Waterfall (curl -> python3 fallback) ----

const pythonHTTPProbeScript = `
import sys, json, time, socket, ssl, urllib.parse, http.client

cfg = json.loads(sys.stdin.read())
raw_url = cfg["url"]
method = cfg.get("method", "GET").upper()
headers = cfg.get("headers") or {}
body = cfg.get("body", "")
timeout_s = max(1, min(60, int(cfg.get("timeoutSec", 15))))
insecure = bool(cfg.get("insecureTls", False))
follow = bool(cfg.get("followRedirects", True))

u = urllib.parse.urlparse(raw_url)
is_https = (u.scheme == "https")
host = u.hostname or ""
port = u.port or (443 if is_https else 80)
path = u.path or "/"
if u.query:
    path += "?" + u.query

t0 = time.time()
infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
t_dns = time.time()
remote_ip = infos[0][4][0]

sock = socket.socket(infos[0][0], socket.SOCK_STREAM)
sock.settimeout(timeout_s)
sock.connect(infos[0][4])
t_tcp = time.time()

if is_https:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = ctx.wrap_socket(sock, server_hostname=host)
t_tls = time.time()

req_hdrs = {"Host": u.netloc, "User-Agent": "WebOps-NetDebug/1.0", "Connection": "close"}
for k, v in headers.items():
    req_hdrs[k] = v
body_bytes = body.encode("utf-8") if isinstance(body, str) else b""
if body_bytes and "Content-Length" not in req_hdrs and "content-length" not in {k.lower() for k in req_hdrs}:
    req_hdrs["Content-Length"] = str(len(body_bytes))

lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_hdrs.items()]
wire = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body_bytes
sock.sendall(wire)

chunks = []
first_chunk_t = None
total_read = 0
while True:
    data = sock.recv(16384)
    if not data:
        break
    if first_chunk_t is None:
        first_chunk_t = time.time()
    chunks.append(data)
    total_read += len(data)
    if total_read > 2 * 1024 * 1024:
        break
t_end = time.time()
sock.close()

raw = b"".join(chunks)
sep = raw.find(b"\r\n\r\n")
hdr_raw = raw[:sep].decode("iso-8859-1", errors="replace") if sep >= 0 else ""
body_raw = raw[sep+4:] if sep >= 0 else raw
hdr_lines = hdr_raw.split("\r\n")
status_line = hdr_lines[0] if hdr_lines else ""
parts = status_line.split(" ", 2)
http_ver = parts[0] if len(parts) > 0 else "HTTP/1.1"
status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
status_text = parts[2] if len(parts) > 2 else ""
resp_hdrs = {}
for ln in hdr_lines[1:]:
    if ":" in ln:
        k, v = ln.split(":", 1)
        resp_hdrs[k.strip()] = v.strip()

trunc = len(body_raw) > 256 * 1024
body_str = body_raw[:256*1024].decode("utf-8", errors="replace")
ttfb_ref = first_chunk_t or t_end

print(json.dumps({
    "engine": "python3",
    "statusCode": status_code,
    "statusText": status_text,
    "headers": resp_hdrs,
    "rawHeaders": hdr_raw,
    "body": body_str,
    "bodyTruncated": trunc,
    "timing": {
        "dnsMs": round((t_dns - t0) * 1000, 2),
        "tcpMs": round((t_tcp - t_dns) * 1000, 2),
        "tlsMs": round((t_tls - t_tcp) * 1000, 2) if is_https else 0,
        "ttfbMs": round((ttfb_ref - t_tls) * 1000, 2),
        "transferMs": round((t_end - ttfb_ref) * 1000, 2),
        "totalMs": round((t_end - t0) * 1000, 2),
        "remoteIp": remote_ip,
        "httpVersion": http_ver,
        "sizeDownload": len(body_raw),
    },
}))
`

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

	// Build remote script: Tier 1 curl (with timing waterfall), Tier 2 python3 stdlib fallback
	cfgJSON, _ := json.Marshal(req)
	pyB64 := base64.StdEncoding.EncodeToString([]byte(pythonHTTPProbeScript))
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
elif command -v python3 >/dev/null 2>&1; then
  echo "ENGINE=python3"
  python3 -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<http>', 'exec'))" %s
else
  echo "ERROR: neither curl nor python3 found on host" >&2
  exit 127
fi
`, shellQuote(bodyB64), curlExec, shellQuote(rawURL), shellQuote(pyB64))

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+10)*time.Second)
	defer cancel()

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithStdin(pctx, host, remoteScript, string(cfgJSON))
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("HTTP probe failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	engine := "curl"
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	rest := strings.Join(lines, "\n")

	if engine == "python3" {
		var res HTTPProbeResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(rest)), &res); err != nil {
			return nil, fmt.Errorf("parse python3 HTTP probe: %w (%s)", err, strings.TrimSpace(stderr))
		}
		res.CurlCommand = displayCurl
		return &res, nil
	}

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

// ---- 2. TLS/SSL Certificate & Handshake Inspector (openssl -> python3 fallback) ----

const pythonTLSInspectScript = `
import sys, json, socket, ssl, time
from datetime import datetime, timezone

target = sys.argv[1]
port = int(sys.argv[2])
sni = sys.argv[3] or target
timeout_s = max(2, int(sys.argv[4]))

def parse_name(tups):
    parts = []
    for rdn in tups:
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)

verified = True
verify_err = ""
t0 = time.time()
try:
    ctx = ssl.create_default_context()
    raw = socket.create_connection((target, port), timeout=timeout_s)
    conn = ctx.wrap_socket(raw, server_hostname=sni)
except ssl.SSLCertVerificationError as e:
    verified = False
    verify_err = str(e)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((target, port), timeout=timeout_s)
    conn = ctx.wrap_socket(raw, server_hostname=sni)

hs_ms = round((time.time() - t0) * 1000, 2)
ver = conn.version() or ""
cipher = conn.cipher()[0] if conn.cipher() else ""
cert = conn.getpeercert()
conn.close()

certs = []
if cert:
    na = cert.get("notAfter", "")
    nb = cert.get("notBefore", "")
    days = 0
    expired = False
    if na:
        try:
            dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            delta = dt - datetime.now(timezone.utc)
            days = delta.days
            expired = delta.total_seconds() < 0
        except Exception:
            pass
    sans = [v for _, v in cert.get("subjectAltName", [])]
    certs.append({
        "subject": parse_name(cert.get("subject", ())),
        "issuer": parse_name(cert.get("issuer", ())),
        "notBefore": nb,
        "notAfter": na,
        "daysRemaining": days,
        "expired": expired,
        "sans": sans,
        "serial": cert.get("serialNumber", ""),
    })

print(json.dumps({
    "engine": "python3",
    "target": target,
    "port": port,
    "sni": sni,
    "tlsVersion": ver,
    "cipherSuite": cipher,
    "handshakeMs": hs_ms,
    "verified": verified,
    "verifyError": verify_err,
    "certificates": certs,
}))
`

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

	pyB64 := base64.StdEncoding.EncodeToString([]byte(pythonTLSInspectScript))
	// Prefer openssl for full certificate chain extraction; fallback to python3 stdlib ssl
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
elif command -v python3 >/dev/null 2>&1; then
  echo "ENGINE=python3"
  python3 -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<tls>', 'exec'))" %s %s %d %s %d
else
  echo "ERROR: neither openssl nor python3 found on host" >&2
  exit 127
fi
`, timeoutSec, shellQuote(target), port, shellQuote(sni), shellQuote(pyB64), shellQuote(target), port, shellQuote(sni), timeoutSec)

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+8)*time.Second)
	defer cancel()

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("TLS inspect failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	engine := "openssl"
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	rest := strings.Join(lines, "\n")

	if engine == "python3" {
		var res TLSInspectResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(rest)), &res); err != nil {
			return nil, fmt.Errorf("parse python3 TLS output: %w (%s)", err, strings.TrimSpace(stderr))
		}
		return &res, nil
	}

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

// ---- 3. DNS Diagnostics (dig -> python3 RFC 1035 wire client -> nslookup/getent fallback) ----

const pythonDNSProbeScript = `
import sys, json, socket, struct, time, random

domain = sys.argv[1].rstrip(".")
qtype_str = sys.argv[2].upper()
server = sys.argv[3].strip()
use_tcp = (sys.argv[4] == "1")

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "ANY": 255}
RTYPE_NAMES = {v: k for k, v in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
qtype = QTYPES.get(qtype_str, 1)

if not server:
    try:
        with open("/etc/resolv.conf") as f:
            for ln in f:
                ln = ln.strip()
                if ln.startswith("nameserver"):
                    parts = ln.split()
                    if len(parts) >= 2:
                        server = parts[1]
                        break
    except Exception:
        pass
if not server:
    server = "8.8.8.8"

txid = random.randint(1, 65535)
qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".") if p) + b"\x00"
pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)

def read_name(buf, pos, depth=0):
    if depth > 8:
        return "", pos
    labels = []
    orig = None
    while pos < len(buf):
        l = buf[pos]
        if l == 0:
            pos += 1
            if orig is None: orig = pos
            break
        if (l & 0xc0) == 0xc0:
            ptr = ((l & 0x3f) << 8) | buf[pos+1]
            if orig is None: orig = pos + 2
            sub, _ = read_name(buf, ptr, depth + 1)
            if sub: labels.append(sub)
            return ".".join(labels), orig
        pos += 1
        labels.append(buf[pos:pos+l].decode("ascii", errors="replace"))
        pos += l
    return ".".join(labels), (orig if orig is not None else pos)

t0 = time.time()
fam = socket.AF_INET6 if ":" in server else socket.AF_INET
if use_tcp:
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect((server, 53))
    s.sendall(struct.pack("!H", len(pkt)) + pkt)
    lh = s.recv(2)
    rlen = struct.unpack("!H", lh)[0] if len(lh) == 2 else 0
    resp = b""
    while len(resp) < rlen:
        ch = s.recv(rlen - len(resp))
        if not ch: break
        resp += ch
    s.close()
else:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(5.0)
    s.sendto(pkt, (server, 53))
    resp, _ = s.recvfrom(4096)
    s.close()
latency = round((time.time() - t0) * 1000.0, 2)

_, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
rcode = RCODES.get(flags & 0x0f, f"RCODE-{flags & 0x0f}")
pos = 12
for _ in range(qd):
    _, pos = read_name(resp, pos)
    pos += 4

records = []
for _ in range(an):
    name, pos = read_name(resp, pos)
    rt, rc, ttl, rdlen = struct.unpack("!HHIH", resp[pos:pos+10])
    pos += 10
    rd = resp[pos:pos+rdlen]
    val = rd.hex()
    if rt == 1 and rdlen == 4:
        val = socket.inet_ntop(socket.AF_INET, rd)
    elif rt == 28 and rdlen == 16:
        val = socket.inet_ntop(socket.AF_INET6, rd)
    elif rt in (2, 5, 12):
        val, _ = read_name(resp, pos)
    elif rt == 15 and rdlen > 2:
        pref = struct.unpack("!H", rd[:2])[0]
        mx, _ = read_name(resp, pos + 2)
        val = f"{pref} {mx}"
    elif rt == 16:
        p, out = 0, []
        while p < rdlen:
            tl = rd[p]; p += 1
            out.append(rd[p:p+tl].decode("utf-8", errors="replace")); p += tl
        val = " ".join(out)
    elif rt == 33 and rdlen > 6:
        pr, wt, pt = struct.unpack("!HHH", rd[:6])
        tg, _ = read_name(resp, pos + 6)
        val = f"{pr} {wt} {pt} {tg}"
    pos += rdlen
    records.append({"name": name, "ttl": ttl, "class": "IN", "type": RTYPE_NAMES.get(rt, f"TYPE{rt}"), "value": val})

print(json.dumps({
    "engine": "python3_dns",
    "domain": domain,
    "type": qtype_str,
    "server": server,
    "status": rcode,
    "latencyMs": latency,
    "records": records,
    "rawOutput": f";; Python3 RFC1035 Query -> @{server} ({qtype_str} {domain}) status={rcode} time={latency}ms",
}))
`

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

	pyB64 := base64.StdEncoding.EncodeToString([]byte(pythonDNSProbeScript))
	tcpFlag := "0"
	if req.UseTCP {
		tcpFlag = "1"
	}

	script := fmt.Sprintf(`
if command -v dig >/dev/null 2>&1; then
  echo "ENGINE=dig"
  %s 2>&1
elif command -v python3 >/dev/null 2>&1; then
  echo "ENGINE=python3_dns"
  python3 -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<dns>', 'exec'))" %s %s %s %s %s
elif command -v getent >/dev/null 2>&1; then
  echo "ENGINE=getent"
  getent ahosts %s 2>&1
else
  echo "ERROR: neither dig, python3, nor getent found" >&2
  exit 127
fi
`, strings.Join(digArgs, " "), shellQuote(pyB64), shellQuote(domain), shellQuote(rtype), shellQuote(server), shellQuote(tcpFlag), shellQuote(domain))

	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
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

	if engine == "python3_dns" {
		var res DNSProbeResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			return nil, fmt.Errorf("parse python3 DNS output: %w (%s)", err, body)
		}
		return &res, nil
	}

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

// ---- 4. Raw TCP / UDP / WebSocket Payload Tester (python3 stdlib -> nc fallback) ----

const pythonRawProbeScript = `
import sys, json, socket, ssl, time, base64, hashlib, os, struct, urllib.parse

cfg = json.loads(sys.stdin.read())
proto = cfg.get("protocol", "tcp").lower()
target = cfg["target"]
port = int(cfg.get("port") or 0)
payload_b64 = cfg.get("payloadB64", "")
payload = base64.b64decode(payload_b64) if payload_b64 else b""
timeout_s = max(0.5, min(30.0, int(cfg.get("timeoutMs", 3000)) / 1000.0))
max_read = min(262144, max(1024, int(cfg.get("maxReadBytes", 65536))))
use_tls = bool(cfg.get("useTls", False))
insecure = bool(cfg.get("insecureTls", False))

t0 = time.time()
if proto == "ws":
    u = urllib.parse.urlparse(target)
    is_wss = (u.scheme == "wss")
    host = u.hostname or target
    p = u.port or (443 if is_wss else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    s = socket.create_connection((host, p), timeout=timeout_s)
    if is_wss:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    t_conn = time.time()
    key = base64.b64encode(os.urandom(16)).decode()
    hs = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {u.netloc or host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    s.sendall(hs)
    hdr = b""
    while b"\r\n\r\n" not in hdr and len(hdr) < 8192:
        ch = s.recv(1024)
        if not ch: break
        hdr += ch
    if b"101" not in hdr.split(b"\r\n", 1)[0]:
        raise RuntimeError("WebSocket upgrade failed: " + hdr.decode("utf-8", errors="replace")[:200])
    # Send masked client text frame if payload provided
    if payload:
        mask = os.urandom(4)
        plen = len(payload)
        frame = bytearray([0x81])
        if plen < 126:
            frame.append(0x80 | plen)
        elif plen < 65536:
            frame.append(0x80 | 126)
            frame.extend(struct.pack("!H", plen))
        else:
            frame.append(0x80 | 127)
            frame.extend(struct.pack("!Q", plen))
        frame.extend(mask)
        frame.extend(bytes(payload[i] ^ mask[i % 4] for i in range(plen)))
        s.sendall(bytes(frame))
    s.settimeout(min(timeout_s, 3.0))
    resp_msg = b""
    try:
        fh = s.recv(2)
        if len(fh) == 2:
            rlen = fh[1] & 0x7f
            if rlen == 126:
                rlen = struct.unpack("!H", s.recv(2))[0]
            elif rlen == 127:
                rlen = struct.unpack("!Q", s.recv(8))[0]
            while len(resp_msg) < min(rlen, max_read):
                ch = s.recv(min(rlen - len(resp_msg), 8192))
                if not ch: break
                resp_msg += ch
    except socket.timeout:
        pass
    s.close()
    t_end = time.time()
    print(json.dumps({
        "engine": "python3",
        "protocol": "ws",
        "connected": True,
        "connectMs": round((t_conn - t0) * 1000, 2),
        "totalMs": round((t_end - t0) * 1000, 2),
        "bytesSent": len(payload),
        "bytesRecv": len(resp_msg),
        "responseText": resp_msg.decode("utf-8", errors="replace"),
        "responseHex": resp_msg.hex(),
    }))
elif proto == "udp":
    fam = socket.AF_INET6 if ":" in target else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout_s)
    s.connect((target, port))
    t_conn = time.time()
    if payload:
        s.send(payload)
    resp = b""
    try:
        resp = s.recv(max_read)
    except socket.timeout:
        pass
    s.close()
    t_end = time.time()
    print(json.dumps({
        "engine": "python3",
        "protocol": "udp",
        "connected": True,
        "connectMs": round((t_conn - t0) * 1000, 2),
        "totalMs": round((t_end - t0) * 1000, 2),
        "bytesSent": len(payload),
        "bytesRecv": len(resp),
        "responseText": resp.decode("utf-8", errors="replace"),
        "responseHex": resp.hex(),
    }))
else:
    s = socket.create_connection((target, port), timeout=timeout_s)
    if use_tls:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=target)
    t_conn = time.time()
    if payload:
        s.sendall(payload)
    s.settimeout(min(timeout_s, 3.0))
    chunks = []
    total = 0
    try:
        while total < max_read:
            ch = s.recv(min(8192, max_read - total))
            if not ch:
                break
            chunks.append(ch)
            total += len(ch)
            s.settimeout(0.35)
    except socket.timeout:
        pass
    s.close()
    resp = b"".join(chunks)
    t_end = time.time()
    print(json.dumps({
        "engine": "python3",
        "protocol": "tcp",
        "connected": True,
        "connectMs": round((t_conn - t0) * 1000, 2),
        "totalMs": round((t_end - t0) * 1000, 2),
        "bytesSent": len(payload),
        "bytesRecv": len(resp),
        "responseText": resp.decode("utf-8", errors="replace"),
        "responseHex": resp.hex(),
    }))
`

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

	inJSON, _ := json.Marshal(map[string]any{
		"protocol":     proto,
		"target":       target,
		"port":         req.Port,
		"payloadB64":   base64.StdEncoding.EncodeToString(payloadBytes),
		"timeoutMs":    timeoutMs,
		"maxReadBytes": req.MaxReadBytes,
		"useTls":       req.UseTLS,
		"insecureTls":  req.InsecureTLS,
	})

	pyB64 := base64.StdEncoding.EncodeToString([]byte(pythonRawProbeScript))
	script := fmt.Sprintf(`
if command -v python3 >/dev/null 2>&1; then
  echo "ENGINE=python3"
  python3 -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<raw>', 'exec'))" %s
elif command -v nc >/dev/null 2>&1 && [ %s != "ws" ]; then
  echo "ENGINE=nc"
  printf '%%s' %s | base64 -d | nc %s -w %d %s %d | base64 -w 0 2>/dev/null || true
else
  echo "ERROR: python3 is required for raw protocol testing" >&2
  exit 127
fi
`, shellQuote(pyB64), shellQuote(proto),
		shellQuote(base64.StdEncoding.EncodeToString(payloadBytes)),
		map[bool]string{true: "-u", false: ""}[proto == "udp"],
		(timeoutMs+999)/1000, shellQuote(target), req.Port)

	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs/1000+12)*time.Second)
	defer cancel()

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithStdin(pctx, host, script, string(inJSON))
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("protocol probe failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	engine := "python3"
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	body := strings.TrimSpace(strings.Join(lines, "\n"))

	if engine == "python3" {
		var res RawSocketProbeResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			errMsg := strings.TrimSpace(stderr)
			if errMsg == "" {
				errMsg = body
			}
			return &RawSocketProbeResult{
				Engine:    "python3",
				Protocol:  proto,
				Connected: false,
				Error:     errMsg,
			}, nil
		}
		return &res, nil
	}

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

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100.0
}
