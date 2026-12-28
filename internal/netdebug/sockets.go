package netdebug

import (
	"bufio"
	"bytes"
	"context"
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
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
  echo "ENGINE=darwin_netstat"
  (netstat -anv -p tcp 2>/dev/null; netstat -anv -p udp 2>/dev/null) | head -n 4000
elif command -v ss >/dev/null 2>&1; then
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

// InspectSockets collects active TCP/UDP sockets with PID/process mapping.
// Priority 1: embedded pure-Go /proc + fd-inode inspector (zero ss/netstat dependency);
// Fallback: ss -> netstat -> shell /proc/net/*.
func (m *Manager) InspectSockets(ctx context.Context, host *model.Host, useSudo bool) (*SocketInspectResult, error) {
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	stdout, used, herr := m.execHelperJSONWithSudo(pctx, host, "sockets", nil, useSudo)
	if used && (herr != nil || strings.TrimSpace(stdout) == "") && useSudo {
		stdout, used, herr = m.execHelperJSONWithSudo(pctx, host, "sockets", nil, false)
	}
	if used && herr == nil && strings.TrimSpace(stdout) != "" {
		var res SocketInspectResult
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err == nil {
			res.HostID = host.ID
			res.HostName = host.Name
			res.Engine = "go_helper"
			if res.StateCounts == nil {
				res.StateCounts = map[string]int{}
			}
			if res.Sockets == nil {
				res.Sockets = []SocketEntry{}
			}
			res.CollectedAt = time.Now().UTC()
			return &res, nil
		}
	}

	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, socketInspectScript, useSudo)
	if (err != nil || strings.TrimSpace(stdout) == "") && useSudo {
		stdout, stderr, _, err = m.sshMgr.ExecOutputWithSudo(pctx, host, socketInspectScript, false)
	}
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
	case "darwin_netstat":
		res.Sockets = parseDarwinNetstatOutput(body)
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

var darwinProcPIDRe = regexp.MustCompile(`(.+):(\d+)$`)

func parseDarwinNetstatOutput(body string) []SocketEntry {
	var out []SocketEntry
	for _, line := range strings.Split(body, "\n") {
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
		lAddr, lPort := splitDarwinHostPort(f[3])
		rAddr, rPort := splitDarwinHostPort(f[4])

		state := "UNCONN"
		procStart := 9
		if isTCP {
			if len(f) >= 6 {
				state = normalizeSocketState(f[5])
			}
			procStart = 10
		}

		var pid int
		var proc string
		if len(f) >= procStart+9 {
			procToken := strings.Join(f[procStart:len(f)-8], " ")
			if m := darwinProcPIDRe.FindStringSubmatch(procToken); len(m) == 3 {
				proc = strings.TrimSpace(m[1])
				pid, _ = strconv.Atoi(m[2])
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
		out = append(out, SocketEntry{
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
	}
	return out
}

func splitDarwinHostPort(tok string) (string, int) {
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

// ---- Active Port Scanner & Service Banner Grabber (embedded Go helper -> nc -> /dev/tcp fallback) ----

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

	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	// Priority 1: Embedded pure-Go concurrent port scanner & banner grabber (zero python3/nc dependency)
	if stdout, used, herr := m.execHelperJSON(pctx, host, "scan", map[string]any{
		"target":      target,
		"protocol":    proto,
		"ports":       ports,
		"timeoutMs":   timeoutMs,
		"grabBanner":  req.GrabBanner,
		"concurrency": workers,
	}); used {
		if herr != nil {
			return nil, herr
		}
		var entries []PortScanEntry
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &entries); err != nil {
			return nil, fmt.Errorf("parse go_helper port scan result: %w", err)
		}
		openCount := 0
		for _, e := range entries {
			if e.Open {
				openCount++
			}
		}
		return &PortScanResult{
			HostID:     host.ID,
			Target:     target,
			Protocol:   proto,
			Engine:     "go_helper",
			DurationMs: time.Since(start).Milliseconds(),
			OpenCount:  openCount,
			Results:    entries,
		}, nil
	}

	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	timeoutSec := (timeoutMs + 999) / 1000
	if timeoutSec < 1 {
		timeoutSec = 1
	}

	// Fallback (exotic architectures without embedded Go helper): nc -> /dev/tcp
	script := fmt.Sprintf(`
if command -v nc >/dev/null 2>&1; then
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
`, strings.Join(portStrs, " "),
		map[bool]string{true: "-u", false: ""}[proto == "udp"], timeoutSec, shellQuote(target),
		strings.Join(portStrs, " "), timeoutSec, target)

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
		Engine:    "go_helper",
		Status:    "running",
		Logs:      []string{},
		StartedAt: now,
		ExpiresAt: now.Add(time.Duration(dur) * time.Second),
	}

	var inner string
	if helperPath, _, herr := m.EnsureRemoteHelper(ctx, host); herr == nil && helperPath != "" {
		sessObj.Engine = "go_helper"
		inner = fmt.Sprintf("exec %s echo %s %s %d %d",
			shellQuote(helperPath), shellQuote(proto), shellQuote(bindAddr), req.Port, dur)
	} else {
		sessObj.Engine = "nc"
		inner = fmt.Sprintf(`
if command -v nc >/dev/null 2>&1; then
  echo "READY %s %s:%d (nc fallback)"
  timeout %d nc -l %s -k -v -p %d 2>&1 || timeout %d nc -l %s %d 2>&1
  echo "DONE"
else
  echo "ERROR: neither embedded Go helper nor nc found on host" >&2
  exit 127
fi
`, proto, bindAddr, req.Port,
			dur, map[bool]string{true: "-u", false: ""}[proto == "udp"], req.Port,
			dur, map[bool]string{true: "-u", false: ""}[proto == "udp"], req.Port)
	}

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
