package netdebug

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"webops/internal/model"
)

const socketInspectScript = `
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
if command -v ss >/dev/null 2>&1; then
  echo "ENGINE=ss"
  ss -H -tunapoi 2>/dev/null | head -n 4000
elif command -v netstat >/dev/null 2>&1; then
  echo "ENGINE=netstat"
  netstat -tunap 2>/dev/null | tail -n +3 | head -n 2000
else
  echo "ENGINE=procfs"
  for f in tcp tcp6 udp udp6; do
    if [ -r "/proc/net/$f" ]; then
      echo "===PROC_$f==="
      head -n 1000 "/proc/net/$f"
    fi
  done
fi
`

var (
	ssPIDRe     = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)
	ssRTTRe     = regexp.MustCompile(`rtt:([0-9.]+)/`)
	ssCwndRe    = regexp.MustCompile(`\bcwnd:(\d+)`)
	ssRetransRe = regexp.MustCompile(`retrans:\d+/(\d+)`)
)

// InspectSockets collects active TCP/UDP sockets with kernel metrics (ss -> netstat -> /proc/net/* fallback).
func (m *Manager) InspectSockets(ctx context.Context, host *model.Host, useSudo bool) (*SocketInspectResult, error) {
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, socketInspectScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("inspect sockets failed: %v (%s)", err, strings.TrimSpace(stderr))
	}

	res := ParseSocketsOutput(stdout)
	res.HostID = host.ID
	res.HostName = host.Name
	res.CollectedAt = time.Now().UTC()
	return res, nil
}

// ParseSocketsOutput parses output from `ss -H -tunapoi`, `netstat -tunap`, or `/proc/net/{tcp,tcp6,udp,udp6}`.
func ParseSocketsOutput(raw string) *SocketInspectResult {
	res := &SocketInspectResult{
		Engine:      "procfs",
		StateCounts: make(map[string]int),
		Sockets:     []SocketEntry{},
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return res
	}
	startIdx := 0
	if strings.HasPrefix(lines[0], "ENGINE=") {
		res.Engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		startIdx = 1
	}
	body := strings.Join(lines[startIdx:], "\n")

	switch res.Engine {
	case "ss":
		res.Sockets = parseSSOutput(body)
	case "netstat":
		res.Sockets = parseNetstatOutput(body)
	default:
		res.Engine = "procfs"
		res.Sockets = parseProcNetOutput(body)
	}

	for _, s := range res.Sockets {
		st := s.State
		if st == "" {
			st = "UNKNOWN"
		}
		res.StateCounts[st]++
	}
	res.Total = len(res.Sockets)
	return res
}

func parseSSOutput(body string) []SocketEntry {
	var out []SocketEntry
	var cur *SocketEntry
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Indented continuation line carries tcp_info (rtt, cwnd, retrans)
		if strings.HasPrefix(line, "\t") || strings.HasPrefix(line, " ") {
			if cur != nil {
				if m := ssRTTRe.FindStringSubmatch(line); len(m) == 2 {
					cur.RTTMs, _ = strconv.ParseFloat(m[1], 64)
				}
				if m := ssCwndRe.FindStringSubmatch(line); len(m) == 2 {
					cur.Cwnd, _ = strconv.Atoi(m[1])
				}
				if m := ssRetransRe.FindStringSubmatch(line); len(m) == 2 {
					cur.Retrans, _ = strconv.Atoi(m[1])
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[0])
		state := normalizeSocketState(fields[1])
		recvQ, _ := strconv.Atoi(fields[2])
		sendQ, _ := strconv.Atoi(fields[3])
		lAddr, lPort := splitHostPortLoose(fields[4])
		rAddr, rPort := splitHostPortLoose(fields[5])

		entry := SocketEntry{
			Protocol:   proto,
			State:      state,
			LocalAddr:  lAddr,
			LocalPort:  lPort,
			RemoteAddr: rAddr,
			RemotePort: rPort,
			RecvQ:      recvQ,
			SendQ:      sendQ,
		}
		if len(fields) > 6 {
			rest := strings.Join(fields[6:], " ")
			if m := ssPIDRe.FindStringSubmatch(rest); len(m) == 3 {
				entry.Process = m[1]
				entry.PID, _ = strconv.Atoi(m[2])
			}
		}
		out = append(out, entry)
		cur = &out[len(out)-1]
	}
	return out
}

func parseNetstatOutput(body string) []SocketEntry {
	var out []SocketEntry
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[0])
		recvQ, _ := strconv.Atoi(fields[1])
		sendQ, _ := strconv.Atoi(fields[2])
		lAddr, lPort := splitHostPortLoose(fields[3])
		rAddr, rPort := splitHostPortLoose(fields[4])
		state := "UNCONN"
		pidField := ""
		if strings.HasPrefix(proto, "tcp") {
			state = normalizeSocketState(fields[5])
			if len(fields) > 6 {
				pidField = fields[6]
			}
		} else {
			pidField = fields[5]
		}
		var pid int
		var proc string
		if p, name, ok := strings.Cut(pidField, "/"); ok {
			pid, _ = strconv.Atoi(p)
			proc = name
		}
		out = append(out, SocketEntry{
			Protocol:   proto,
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
	}
	return out
}

func parseProcNetOutput(body string) []SocketEntry {
	var out []SocketEntry
	sections := splitDebugSections(body)
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		sec := sections["PROC_"+proto]
		if sec == "" {
			continue
		}
		isV6 := strings.HasSuffix(proto, "6")
		lines := strings.Split(sec, "\n")
		for i, ln := range lines {
			if i == 0 && strings.Contains(ln, "local_address") {
				continue
			}
			fields := strings.Fields(ln)
			if len(fields) < 5 {
				continue
			}
			lAddr, lPort := parseProcAddr(fields[1], isV6)
			rAddr, rPort := parseProcAddr(fields[2], isV6)
			stHex, _ := strconv.ParseInt(fields[3], 16, 32)
			state := procTCPStateName(int(stHex), strings.HasPrefix(proto, "udp"))
			var sendQ, recvQ int
			if tx, rx, ok := strings.Cut(fields[4], ":"); ok {
				sv, _ := strconv.ParseInt(tx, 16, 32)
				rv, _ := strconv.ParseInt(rx, 16, 32)
				sendQ, recvQ = int(sv), int(rv)
			}
			out = append(out, SocketEntry{
				Protocol:   proto,
				State:      state,
				LocalAddr:  lAddr,
				LocalPort:  lPort,
				RemoteAddr: rAddr,
				RemotePort: rPort,
				RecvQ:      recvQ,
				SendQ:      sendQ,
			})
		}
	}
	return out
}

func parseProcAddr(tok string, isV6 bool) (string, int) {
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
		// Linux /proc/net/tcp stores IPv4 in host byte order (little-endian on x86/arm64)
		ip := net.IPv4(b[3], b[2], b[1], b[0])
		return ip.String(), int(p64)
	}
	if isV6 && len(b) == 16 {
		// 4 little-endian 32-bit words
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

func procTCPStateName(code int, isUDP bool) string {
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

func normalizeSocketState(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	switch s {
	case "ESTAB", "ESTABLISHED":
		return "ESTABLISHED"
	case "TIME_WAIT", "TIME-WAIT":
		return "TIME-WAIT"
	case "CLOSE_WAIT", "CLOSE-WAIT":
		return "CLOSE-WAIT"
	case "SYN_RECV", "SYN-RECV":
		return "SYN-RECV"
	case "SYN_SENT", "SYN-SENT":
		return "SYN-SENT"
	case "FIN_WAIT1", "FIN-WAIT-1":
		return "FIN-WAIT-1"
	case "FIN_WAIT2", "FIN-WAIT-2":
		return "FIN-WAIT-2"
	case "LAST_ACK", "LAST-ACK":
		return "LAST-ACK"
	default:
		return s
	}
}

func splitHostPortLoose(s string) (string, int) {
	s = strings.TrimSpace(s)
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return s, 0
	}
	host := strings.Trim(s[:idx], "[]")
	portStr := s[idx+1:]
	if portStr == "*" {
		return host, 0
	}
	p, _ := strconv.Atoi(portStr)
	return host, p
}

// ---- Active Port Scanner & Service Banner Grabber ----

const pythonPortScanScript = `
import sys, json, socket, time
from concurrent.futures import ThreadPoolExecutor

target = sys.argv[1]
proto = sys.argv[2]
ports = [int(x) for x in sys.argv[3].split(",") if x]
timeout_s = max(0.2, int(sys.argv[4]) / 1000.0)
grab = (sys.argv[5] == "1")
workers = min(64, max(1, int(sys.argv[6])))

COMMON = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP", 993: "IMAPS", 3306: "MySQL", 5432: "PostgreSQL",
    5672: "RabbitMQ", 6379: "Redis", 6443: "Kubernetes API", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 9000: "ClickHouse/PHP", 9092: "Kafka", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}

def probe_tcp(port):
    t0 = time.time()
    s = socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((target, port))
        ms = round((time.time() - t0) * 1000.0, 2)
        banner = ""
        svc = COMMON.get(port, "")
        if grab:
            try:
                s.settimeout(min(1.0, timeout_s))
                if port in (80, 8080, 8000, 8888, 9200):
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                elif port in (6379, 6380):
                    s.sendall(b"PING\r\n")
                data = s.recv(256)
                if data:
                    banner = "".join(chr(b) if 32 <= b < 127 else (" " if b in (10, 13, 9) else ".") for b in data).strip()[:160]
                    if banner.startswith("SSH-"):
                        svc = "SSH"
                    elif banner.startswith("HTTP/"):
                        svc = "HTTP"
                    elif "+PONG" in banner or "-NOAUTH" in banner:
                        svc = "Redis"
                    elif "mysql" in banner.lower() or "mariadb" in banner.lower():
                        svc = "MySQL"
            except Exception:
                pass
        return {"port": port, "protocol": "tcp", "open": True, "status": "open", "latencyMs": ms, "service": svc, "banner": banner}
    except socket.timeout:
        return {"port": port, "protocol": "tcp", "open": False, "status": "filtered", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, ""), "error": "timeout"}
    except ConnectionRefusedError:
        return {"port": port, "protocol": "tcp", "open": False, "status": "closed", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, ""), "error": "connection refused"}
    except Exception as e:
        return {"port": port, "protocol": "tcp", "open": False, "status": "closed", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, ""), "error": str(e)}
    finally:
        try: s.close()
        except Exception: pass

def probe_udp(port):
    t0 = time.time()
    s = socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout_s)
    try:
        s.connect((target, port))
        payload = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03" if port == 53 else b"\x00"
        s.send(payload)
        data = s.recv(128)
        ms = round((time.time() - t0) * 1000.0, 2)
        banner = "".join(chr(b) if 32 <= b < 127 else "." for b in data).strip()[:100]
        return {"port": port, "protocol": "udp", "open": True, "status": "open", "latencyMs": ms, "service": COMMON.get(port, ""), "banner": banner}
    except ConnectionRefusedError:
        return {"port": port, "protocol": "udp", "open": False, "status": "closed", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, ""), "error": "ICMP port unreachable"}
    except socket.timeout:
        return {"port": port, "protocol": "udp", "open": True, "status": "open|filtered", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, "")}
    except Exception as e:
        return {"port": port, "protocol": "udp", "open": False, "status": "closed", "latencyMs": round((time.time()-t0)*1000.0, 2), "service": COMMON.get(port, ""), "error": str(e)}
    finally:
        try: s.close()
        except Exception: pass

fn = probe_udp if proto == "udp" else probe_tcp
with ThreadPoolExecutor(max_workers=workers) as ex:
    res = list(ex.map(fn, ports))
res.sort(key=lambda x: x["port"])
print(json.dumps(res))
`

// ScanPorts probes target ports from a remote managed host (python3 concurrent scanner -> nc -> /dev/tcp fallback).
func (m *Manager) ScanPorts(ctx context.Context, host *model.Host, req PortScanRequest) (*PortScanResult, error) {
	target, err := ValidateTargetHost(req.Target)
	if err != nil {
		return nil, err
	}
	ports, err := ParsePortList(req.Ports, 256)
	if err != nil {
		return nil, err
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "udp" {
		proto = "tcp"
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}
	workers := req.Concurrency
	if workers <= 0 {
		workers = 32
	}
	if workers > 64 {
		workers = 64
	}

	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	portCSV := strings.Join(portStrs, ",")
	grabFlag := "0"
	if req.GrabBanner {
		grabFlag = "1"
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(pythonPortScanScript))
	timeoutSec := (timeoutMs + 999) / 1000
	if timeoutSec < 1 {
		timeoutSec = 1
	}

	// Tier 1: python3 concurrent scanner; Tier 2: nc; Tier 3: /dev/tcp
	script := fmt.Sprintf(`
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
if command -v python3 >/dev/null 2>&1; then
  echo "ENGINE=python3"
  python3 -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<scan>', 'exec'))" %s %s %s %s %d %s %d
elif command -v nc >/dev/null 2>&1; then
  echo "ENGINE=nc"
  for p in %s; do
    t0=$(date +%%s%%3N 2>/dev/null || echo 0)
    if nc -z %s -w %d %s "$p" >/dev/null 2>&1; then
      t1=$(date +%%s%%3N 2>/dev/null || echo 0)
      printf 'PORT\t%%s\topen\t%%s\n' "$p" "$((t1 - t0))"
    else
      printf 'PORT\t%%s\tclosed\t0\n' "$p"
    fi
  done
else
  echo "ENGINE=devtcp"
  for p in %s; do
    if timeout %d sh -c "exec 3<>/dev/tcp/%s/$p" 2>/dev/null; then
      printf 'PORT\t%%s\topen\t1\n' "$p"
    else
      printf 'PORT\t%%s\tclosed\t0\n' "$p"
    fi
  done
fi
`, shellQuote(b64), shellQuote(target), shellQuote(proto), shellQuote(portCSV), timeoutMs, shellQuote(grabFlag), workers,
		strings.Join(portStrs, " "),
		map[bool]string{true: "-u", false: ""}[proto == "udp"], timeoutSec, shellQuote(target),
		strings.Join(portStrs, " "), timeoutSec, target)

	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("port scan failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	res := &PortScanResult{
		HostID:     host.ID,
		Target:     target,
		Protocol:   proto,
		DurationMs: time.Since(start).Milliseconds(),
		Results:    []PortScanEntry{},
	}

	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		res.Engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	body := strings.TrimSpace(strings.Join(lines, "\n"))

	if res.Engine == "python3" {
		if err := json.Unmarshal([]byte(body), &res.Results); err != nil {
			return nil, fmt.Errorf("parse port scan output: %w (%s)", err, body)
		}
	} else {
		for _, ln := range lines {
			if !strings.HasPrefix(ln, "PORT\t") {
				continue
			}
			parts := strings.Split(ln, "\t")
			if len(parts) < 4 {
				continue
			}
			p, _ := strconv.Atoi(parts[1])
			ms, _ := strconv.ParseFloat(parts[3], 64)
			open := parts[2] == "open"
			res.Results = append(res.Results, PortScanEntry{
				Port:      p,
				Protocol:  proto,
				Open:      open,
				Status:    parts[2],
				LatencyMs: ms,
			})
		}
		sort.Slice(res.Results, func(i, j int) bool { return res.Results[i].Port < res.Results[j].Port })
	}

	for _, e := range res.Results {
		if e.Open {
			res.OpenCount++
		}
	}
	return res, nil
}

// ---- Ephemeral Echo / Sink Port Listener ----

type echoControl struct {
	mu      sync.Mutex
	session *EchoListenerSession
	cancel  context.CancelFunc
}

func (ec *echoControl) Stop() {
	if ec.cancel != nil {
		ec.cancel()
	}
}

const pythonEchoServerScript = `
import sys, socket, select, time, signal

proto = sys.argv[1]
bind_addr = sys.argv[2]
port = int(sys.argv[3])
dur = int(sys.argv[4])

running = True
def on_sig(s, f):
    global running
    running = False
signal.signal(signal.SIGTERM, on_sig)
signal.signal(signal.SIGINT, on_sig)

fam = socket.AF_INET6 if ":" in bind_addr else socket.AF_INET
if proto == "udp":
    srv = socket.socket(fam, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_addr, port))
    srv.setblocking(False)
    print(f"READY udp {bind_addr}:{port}", flush=True)
    end = time.time() + dur
    while running and time.time() < end:
        r, _, _ = select.select([srv], [], [], 0.25)
        if not r:
            continue
        data, addr = srv.recvfrom(4096)
        preview = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:80])
        print(f"HIT from={addr[0]}:{addr[1]} bytes={len(data)} data={preview}", flush=True)
        try:
            srv.sendto(b"WEBOPS-ECHO: " + data[:256], addr)
        except Exception:
            pass
    srv.close()
else:
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_addr, port))
    srv.listen(32)
    srv.setblocking(False)
    print(f"READY tcp {bind_addr}:{port}", flush=True)
    end = time.time() + dur
    while running and time.time() < end:
        r, _, _ = select.select([srv], [], [], 0.25)
        if not r:
            continue
        try:
            conn, addr = srv.accept()
            conn.settimeout(1.0)
            data = b""
            try:
                data = conn.recv(1024)
            except Exception:
                pass
            preview = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:80])
            print(f"HIT from={addr[0]}:{addr[1]} bytes={len(data)} data={preview}", flush=True)
            try:
                conn.sendall(b"WEBOPS-ECHO-OK\r\n" + data[:256])
            except Exception:
                pass
            conn.close()
        except Exception:
            pass
    srv.close()
print("DONE", flush=True)
`

// StartEchoListener starts a temporary auto-expiring TCP/UDP test listener on a remote host.
func (m *Manager) StartEchoListener(ctx context.Context, host *model.Host, req EchoListenerRequest) (*EchoListenerSession, error) {
	if req.Port < 1 || req.Port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", req.Port)
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "udp" {
		proto = "tcp"
	}
	bindAddr := strings.TrimSpace(req.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	if err := ValidateIPOrHost(bindAddr); err != nil {
		return nil, err
	}
	dur := req.DurationSec
	if dur <= 0 {
		dur = 30
	}
	if dur > 120 {
		dur = 120
	}
	useSudo := req.Port < 1024
	if req.UseSudo != nil {
		useSudo = *req.UseSudo
	}

	id := uuid.NewString()
	now := time.Now().UTC()
	sessObj := &EchoListenerSession{
		ID:        id,
		HostID:    host.ID,
		HostName:  host.Name,
		Protocol:  proto,
		BindAddr:  bindAddr,
		Port:      req.Port,
		Engine:    "python3",
		Status:    "running",
		Logs:      []string{},
		StartedAt: now,
		ExpiresAt: now.Add(time.Duration(dur) * time.Second),
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(pythonEchoServerScript))
	inner := fmt.Sprintf(`
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
if command -v python3 >/dev/null 2>&1; then
  exec python3 -u -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<echo>', 'exec'))" %s %s %s %d %d
elif command -v nc >/dev/null 2>&1; then
  echo "READY %s %s:%d (nc fallback)"
  timeout %d nc -l %s -k -v -p %d 2>&1 || timeout %d nc -l %s %d 2>&1
  echo "DONE"
else
  echo "ERROR: neither python3 nor nc found on host" >&2
  exit 127
fi
`, shellQuote(b64), shellQuote(proto), shellQuote(bindAddr), req.Port, dur,
		proto, bindAddr, req.Port,
		dur, map[bool]string{true: "-u", false: ""}[proto == "udp"], req.Port,
		dur, map[bool]string{true: "-u", false: ""}[proto == "udp"], req.Port)

	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, "", useSudo, "")
	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(dur+10)*time.Second)

	ec := &echoControl{session: sessObj, cancel: cancel}
	m.mu.Lock()
	m.echoListeners[id] = ec
	m.mu.Unlock()

	readyCh := make(chan error, 1)
	go func() {
		defer func() {
			time.AfterFunc(2*time.Minute, func() {
				m.mu.Lock()
				delete(m.echoListeners, id)
				m.mu.Unlock()
			})
		}()
		client, err := m.sshMgr.GetClient(runCtx, host)
		if err != nil {
			ec.mu.Lock()
			ec.session.Status = "error"
			ec.session.Error = err.Error()
			ec.mu.Unlock()
			readyCh <- err
			return
		}
		sshSess, err := client.NewSession()
		if err != nil {
			ec.mu.Lock()
			ec.session.Status = "error"
			ec.session.Error = err.Error()
			ec.mu.Unlock()
			readyCh <- err
			return
		}
		defer sshSess.Close()

		if wrappedStdin != "" {
			sshSess.Stdin = strings.NewReader(wrappedStdin)
		}
		stdout, err := sshSess.StdoutPipe()
		if err != nil {
			readyCh <- err
			return
		}
		var errBuf bytes.Buffer
		sshSess.Stderr = &errBuf
		if err := sshSess.Start(wrappedCmd); err != nil {
			readyCh <- err
			return
		}

		watchDone := make(chan struct{})
		go func() {
			select {
			case <-runCtx.Done():
				_ = sshSess.Signal(ssh.SIGTERM)
				time.Sleep(200 * time.Millisecond)
				_ = sshSess.Signal(ssh.SIGKILL)
				_ = sshSess.Close()
			case <-watchDone:
			}
		}()
		defer close(watchDone)

		sc := bufio.NewScanner(stdout)
		signaled := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			ec.mu.Lock()
			if strings.HasPrefix(line, "READY ") {
				if strings.Contains(line, "(nc fallback)") {
					ec.session.Engine = "nc"
				}
				ec.session.Logs = append(ec.session.Logs, line)
				if !signaled {
					signaled = true
					readyCh <- nil
				}
			} else if strings.HasPrefix(line, "HIT ") {
				ec.session.Hits++
				if len(ec.session.Logs) < 200 {
					ec.session.Logs = append(ec.session.Logs, time.Now().UTC().Format("15:04:05")+" "+line)
				}
			} else if line != "DONE" {
				if len(ec.session.Logs) < 200 {
					ec.session.Logs = append(ec.session.Logs, line)
				}
			}
			ec.mu.Unlock()
		}

		waitErr := sshSess.Wait()
		ec.mu.Lock()
		if !signaled {
			errText := strings.TrimSpace(errBuf.String())
			if errText == "" && waitErr != nil {
				errText = waitErr.Error()
			}
			if errText == "" {
				errText = "listener exited before ready (port may already be in use or permission denied)"
			}
			ec.session.Status = "error"
			ec.session.Error = errText
			readyCh <- fmt.Errorf("%s", errText)
		} else {
			if runCtx.Err() != nil {
				ec.session.Status = "stopped"
			} else {
				ec.session.Status = "completed"
			}
		}
		ec.mu.Unlock()
	}()

	select {
	case err := <-readyCh:
		if err != nil {
			return nil, err
		}
	case <-time.After(8 * time.Second):
		cancel()
		return nil, fmt.Errorf("timed out waiting for echo listener to bind port %d", req.Port)
	}

	ec.mu.Lock()
	cp := *ec.session
	cp.Logs = append([]string(nil), ec.session.Logs...)
	ec.mu.Unlock()
	return &cp, nil
}

func (m *Manager) GetEchoListener(id string) (*EchoListenerSession, bool) {
	m.mu.RLock()
	ec, ok := m.echoListeners[id]
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	cp := *ec.session
	cp.Logs = append([]string(nil), ec.session.Logs...)
	return &cp, true
}

func (m *Manager) ListEchoListeners(hostID string) []*EchoListenerSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*EchoListenerSession, 0, len(m.echoListeners))
	for _, ec := range m.echoListeners {
		ec.mu.Lock()
		if hostID == "" || ec.session.HostID == hostID {
			cp := *ec.session
			cp.Logs = append([]string(nil), ec.session.Logs...)
			out = append(out, &cp)
		}
		ec.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

func (m *Manager) StopEchoListener(id string) bool {
	m.mu.RLock()
	ec, ok := m.echoListeners[id]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	ec.Stop()
	return true
}
