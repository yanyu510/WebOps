package netdebug

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"webops/internal/model"
)

// CaptureEvent is pushed over WebSocket to live capture subscribers.
type CaptureEvent struct {
	Type    string         `json:"type"` // "packet" | "status" | "error" | "done"
	Packet  *DecodedPacket `json:"packet,omitempty"`
	Record  *CaptureRecord `json:"record,omitempty"`
	Message string         `json:"message,omitempty"`
}

type liveCapture struct {
	record  *CaptureRecord
	cancel  context.CancelFunc
	stopCh  chan struct{}
	once    sync.Once

	mu      sync.RWMutex
	subs    map[chan CaptureEvent]struct{}
	recent  []*DecodedPacket // ring buffer for late-joining WS clients
	done    bool
}

func newLiveCapture(rec *CaptureRecord, cancel context.CancelFunc) *liveCapture {
	return &liveCapture{
		record: rec,
		cancel: cancel,
		stopCh: make(chan struct{}),
		subs:   make(map[chan CaptureEvent]struct{}),
		recent: make([]*DecodedPacket, 0, 256),
	}
}

func (lc *liveCapture) Stop() {
	lc.once.Do(func() {
		close(lc.stopCh)
		if lc.cancel != nil {
			lc.cancel()
		}
	})
}

func (lc *liveCapture) Subscribe() (chan CaptureEvent, []*DecodedPacket, CaptureRecord, bool) {
	ch := make(chan CaptureEvent, 256)
	lc.mu.Lock()
	defer lc.mu.Unlock()
	snap := make([]*DecodedPacket, len(lc.recent))
	copy(snap, lc.recent)
	recCopy := *lc.record
	if !lc.done {
		lc.subs[ch] = struct{}{}
	} else {
		close(ch)
	}
	return ch, snap, recCopy, lc.done
}

func (lc *liveCapture) Unsubscribe(ch chan CaptureEvent) {
	lc.mu.Lock()
	delete(lc.subs, ch)
	lc.mu.Unlock()
}

func (lc *liveCapture) publish(ev CaptureEvent) {
	lc.mu.Lock()
	if ev.Packet != nil {
		if len(lc.recent) >= 500 {
			lc.recent = lc.recent[1:]
		}
		lc.recent = append(lc.recent, ev.Packet)
	}
	for ch := range lc.subs {
		select {
		case ch <- ev:
		default:
			// drop oldest if slow consumer
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
	lc.mu.Unlock()
}

func (lc *liveCapture) finish(status, errMsg string) {
	lc.mu.Lock()
	if lc.done {
		lc.mu.Unlock()
		return
	}
	lc.done = true
	lc.record.Status = status
	lc.record.Error = errMsg
	lc.record.FinishedAt = time.Now().UTC()
	lc.record.DurationMs = lc.record.FinishedAt.Sub(lc.record.CreatedAt).Milliseconds()
	recCopy := *lc.record
	ev := CaptureEvent{
		Type:    "done",
		Record:  &recCopy,
		Message: errMsg,
	}
	for ch := range lc.subs {
		select {
		case ch <- ev:
		default:
		}
		close(ch)
		delete(lc.subs, ch)
	}
	lc.mu.Unlock()
}

// pythonAFPacketScript is a zero-dependency pure Python 3 raw-socket capturer that runs on any
// Linux host with CAP_NET_RAW/root when tcpdump/dumpcap/tshark are NOT installed.
// It emits a 100% standard Wireshark-compatible libpcap (.pcap) binary stream to stdout:
//   - Specific interface: LINKTYPE_ETHERNET (1)
//   - "any" interface:    LINKTYPE_LINUX_SLL (113)
// It automatically excludes the active SSH management connection (via SSH_CONNECTION env) and
// supports structured BPF-like expressions (host, port, tcp, udp, icmp, arp, not port N, etc.).
const pythonAFPacketScript = `
import os, sys, socket, struct, time, select, signal, re

iface = sys.argv[1] if len(sys.argv) > 1 else "any"
snaplen = int(sys.argv[2]) if len(sys.argv) > 2 else 1600
max_pkts = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
max_dur = int(sys.argv[4]) if len(sys.argv) > 4 else 60
exclude_ssh = (sys.argv[5] == "1") if len(sys.argv) > 5 else True
bpf_raw = sys.argv[6].strip() if len(sys.argv) > 6 else ""

ssh_c_ip, ssh_c_port, ssh_s_ip, ssh_s_port = "", 0, "", 0
if exclude_ssh:
    try:
        sc = os.environ.get("SSH_CONNECTION", "").split()
        if len(sc) >= 4:
            ssh_c_ip, ssh_c_port, ssh_s_ip, ssh_s_port = sc[0], int(sc[1]), sc[2], int(sc[3])
    except Exception:
        pass

# Parse common BPF clauses so fallback honors basic filters without wasting SSH bandwidth
want_protos = set()
want_hosts = set()
want_ports = set()
deny_ports = set()
deny_hosts = set()

if bpf_raw:
    tokens = re.findall(r'[a-zA-Z0-9.:/_-]+', bpf_raw.lower())
    i = 0
    neg = False
    while i < len(tokens):
        t = tokens[i]
        if t in ("and", "&&", "or", "||"):
            i += 1
            continue
        if t in ("not", "!"):
            neg = True
            i += 1
            continue
        if t in ("tcp", "udp", "icmp", "icmp6", "arp"):
            if not neg:
                want_protos.add(t)
            neg = False
            i += 1
            continue
        if t in ("host", "src", "dst") and i + 1 < len(tokens):
            nxt = tokens[i + 1]
            if nxt in ("host", "port"):
                i += 1
                continue
            if neg:
                deny_hosts.add(nxt)
            else:
                want_hosts.add(nxt)
            neg = False
            i += 2
            continue
        if t == "port" and i + 1 < len(tokens) and tokens[i + 1].isdigit():
            p = int(tokens[i + 1])
            if neg:
                deny_ports.add(p)
            else:
                want_ports.add(p)
            neg = False
            i += 2
            continue
        neg = False
        i += 1

def parse_meta(frame, is_sll):
    off = 16 if is_sll else 14
    if len(frame) < off:
        return None
    et = struct.unpack("!H", frame[off-2:off])[0]
    while et in (0x8100, 0x88a8) and len(frame) >= off + 4:
        et = struct.unpack("!H", frame[off+2:off+4])[0]
        off += 4
    if et == 0x0806:
        return ("arp", "", "", 0, 0)
    if et == 0x0800 and len(frame) >= off + 20:
        ihl = (frame[off] & 0x0f) * 4
        proto_n = frame[off+9]
        src = socket.inet_ntop(socket.AF_INET, frame[off+12:off+16])
        dst = socket.inet_ntop(socket.AF_INET, frame[off+16:off+20])
        l4 = off + ihl
        if proto_n == 6 and len(frame) >= l4 + 4:
            sp, dp = struct.unpack("!HH", frame[l4:l4+4])
            return ("tcp", src, dst, sp, dp)
        if proto_n == 17 and len(frame) >= l4 + 4:
            sp, dp = struct.unpack("!HH", frame[l4:l4+4])
            return ("udp", src, dst, sp, dp)
        if proto_n == 1:
            return ("icmp", src, dst, 0, 0)
        return ("ip", src, dst, 0, 0)
    if et == 0x86dd and len(frame) >= off + 40:
        nh = frame[off+6]
        src = socket.inet_ntop(socket.AF_INET6, frame[off+8:off+24])
        dst = socket.inet_ntop(socket.AF_INET6, frame[off+24:off+40])
        l4 = off + 40
        if nh == 6 and len(frame) >= l4 + 4:
            sp, dp = struct.unpack("!HH", frame[l4:l4+4])
            return ("tcp", src, dst, sp, dp)
        if nh == 17 and len(frame) >= l4 + 4:
            sp, dp = struct.unpack("!HH", frame[l4:l4+4])
            return ("udp", src, dst, sp, dp)
        if nh == 58:
            return ("icmp6", src, dst, 0, 0)
        return ("ip6", src, dst, 0, 0)
    return ("other", "", "", 0, 0)

def allow_pkt(frame, is_sll):
    meta = parse_meta(frame, is_sll)
    if meta is None:
        return True
    proto, src, dst, sp, dp = meta
    if exclude_ssh and ssh_c_ip and proto == "tcp":
        if (src == ssh_c_ip and sp == ssh_c_port and dst == ssh_s_ip and dp == ssh_s_port) or \
           (dst == ssh_c_ip and dp == ssh_c_port and src == ssh_s_ip and sp == ssh_s_port):
            return False
    if want_protos and proto not in want_protos:
        return False
    if want_hosts and src not in want_hosts and dst not in want_hosts:
        return False
    if deny_hosts and (src in deny_hosts or dst in deny_hosts):
        return False
    if want_ports and sp not in want_ports and dp not in want_ports:
        return False
    if deny_ports and (sp in deny_ports or dp in deny_ports):
        return False
    return True

if not hasattr(socket, "AF_PACKET"):
    sys.stderr.write("AF_PACKET raw socket capture is only supported on Linux; please install tcpdump.\n")
    sys.exit(2)

is_any = (iface == "any" or iface == "")
try:
    if is_any:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(0x0003))
        linktype = 113  # LINKTYPE_LINUX_SLL
    else:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((iface, 0))
        linktype = 1    # LINKTYPE_ETHERNET
except PermissionError:
    sys.stderr.write("Permission denied: packet capture requires root or sudo (CAP_NET_RAW). Enable sudo and retry.\n")
    sys.exit(1)
except OSError as e:
    sys.stderr.write(f"Failed to open capture interface {iface}: {e}\n")
    sys.exit(1)

sock.setblocking(False)
out = sys.stdout.buffer
# Standard libpcap Global Header (little-endian, v2.4)
out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, snaplen, linktype))
out.flush()

running = True
def stop_handler(sig, frm):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)

start = time.time()
count = 0
while running and count < max_pkts:
    rem = max_dur - (time.time() - start)
    if rem <= 0:
        break
    rlist, _, _ = select.select([sock], [], [], min(0.25, rem))
    if not rlist:
        continue
    try:
        raw, addr = sock.recvfrom(65535)
    except BlockingIOError:
        continue
    except OSError:
        break
    if is_any:
        # addr = (ifname, proto, pkttype, hatype, ha)
        _, proto_h, pkttype, hatype, ha = addr
        ha_len = min(len(ha), 8)
        ha_pad = (ha[:8] + b"\x00" * 8)[:8]
        sll = struct.pack("!HHH8sH", pkttype, hatype, ha_len, ha_pad, proto_h)
        frame = sll + raw
    else:
        frame = raw
    if not allow_pkt(frame, is_any):
        continue
    orig_len = len(frame)
    if orig_len > snaplen:
        frame = frame[:snaplen]
    now = time.time()
    sec = int(now)
    usec = int((now - sec) * 1_000_000)
    try:
        out.write(struct.pack("<IIII", sec, usec, len(frame), orig_len))
        out.write(frame)
        out.flush()
    except BrokenPipeError:
        break
    count += 1
sock.close()
`

// StartCapture launches a live agentless packet capture over SSH with automatic multi-tier fallback:
// tcpdump -> dumpcap -> tshark -> zero-install Python3 AF_PACKET raw socket.
func (m *Manager) StartCapture(ctx context.Context, host *model.Host, req StartCaptureRequest, username, lang string) (*CaptureRecord, error) {
	iface, err := ValidateInterface(req.Interface)
	if err != nil {
		return nil, err
	}
	if err := ValidateContainerName(req.ContainerName); err != nil {
		return nil, err
	}
	bpf, err := ValidateBPF(req.BPF)
	if err != nil {
		return nil, err
	}

	snaplen := req.Snaplen
	if snaplen <= 0 {
		snaplen = 1600
	}
	if snaplen > 65535 {
		snaplen = 65535
	}
	maxPackets := req.MaxPackets
	if maxPackets <= 0 {
		maxPackets = 2000
	}
	if maxPackets > 20000 {
		maxPackets = 20000
	}
	maxDur := req.MaxDurationS
	if maxDur <= 0 {
		maxDur = 60
	}
	if maxDur > 600 {
		maxDur = 600
	}
	maxBytesMB := req.MaxBytesMB
	if maxBytesMB <= 0 {
		maxBytesMB = 25
	}
	if maxBytesMB > 100 {
		maxBytesMB = 100
	}
	maxBytes := int64(maxBytesMB) * 1024 * 1024

	excludeSSH := true
	if req.ExcludeSSH != nil {
		excludeSSH = *req.ExcludeSSH
	}
	useSudo := true
	if req.UseSudo != nil {
		useSudo = *req.UseSudo
	}

	// Probe host tools first to pick the optimal available capture engine
	toolsReport, err := m.InspectHostTools(ctx, host, lang, useSudo)
	if err != nil {
		return nil, fmt.Errorf("check host capture capabilities: %w", err)
	}
	engine := toolsReport.CaptureEngine
	if req.Engine == "python3" {
		hasPy := false
		for _, t := range toolsReport.Tools {
			if t.Name == "python3" && t.Available {
				hasPy = true
				break
			}
		}
		if hasPy {
			engine = "python3_af_packet"
		}
	}
	if engine == "none" {
		return nil, fmt.Errorf("host %s has neither tcpdump/dumpcap/tshark nor python3 installed; use Tool Installer first", host.Name)
	}

	// Resolve container PID if capturing inside a Docker/Podman container netns
	containerPID := 0
	if strings.TrimSpace(req.ContainerName) != "" {
		for _, c := range toolsReport.Containers {
			if c.Name == req.ContainerName && (req.ContainerRT == "" || c.Runtime == req.ContainerRT) {
				containerPID = c.PID
				break
			}
		}
		if containerPID <= 0 {
			return nil, fmt.Errorf("running container %q not found on %s", req.ContainerName, host.Name)
		}
	}

	capID := uuid.NewString()
	now := time.Now().UTC()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		target := iface
		if req.ContainerName != "" {
			target = req.ContainerName + ":" + iface
		}
		name = fmt.Sprintf("%s-%s-%s", host.Name, target, now.Format("150405"))
	}
	filePath := filepath.Join(m.captureDir, capID+".pcap")

	rec := &CaptureRecord{
		ID:            capID,
		Name:          name,
		HostID:        host.ID,
		HostName:      host.Name,
		Source:        "live",
		Interface:     iface,
		ContainerName: strings.TrimSpace(req.ContainerName),
		BPF:           bpf,
		Engine:        engine,
		Status:        "running",
		FilePath:      filePath,
		FileFormat:    "pcap",
		CreatedBy:     username,
		CreatedAt:     now,
	}

	if err := m.saveCaptureMeta(rec); err != nil {
		return nil, fmt.Errorf("save capture record: %w", err)
	}

	remoteCmd := buildRemoteCaptureScript(engine, iface, containerPID, snaplen, maxPackets, maxDur, excludeSSH, bpf)
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, remoteCmd, "", useSudo, "")

	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(maxDur+15)*time.Second)
	lc := newLiveCapture(rec, cancel)

	m.mu.Lock()
	m.activeCaps[capID] = lc
	m.mu.Unlock()

	go m.runCaptureLoop(runCtx, lc, host, wrappedCmd, wrappedStdin, maxPackets, maxBytes)

	recCopy := *rec
	return &recCopy, nil
}

func buildRemoteCaptureScript(engine, iface string, containerPID, snaplen, maxPackets, maxDur int, excludeSSH bool, bpf string) string {
	var sb strings.Builder
	// Ensure sbin directories are on PATH (non-interactive SSH often omits /usr/sbin and /sbin)
	// and preserve SSH_CONNECTION across sudo by reading /proc/$PPID/environ when needed.
	sb.WriteString(`
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
__ssh_conn="${SSH_CONNECTION:-}"
if [ -z "$__ssh_conn" ] && [ -r "/proc/$PPID/environ" ]; then
  __ssh_conn=$(tr '\0' '\n' < "/proc/$PPID/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n 1)
fi
export SSH_CONNECTION="$__ssh_conn"
__excl=""
`)
	if excludeSSH {
		sb.WriteString(`
if [ -n "$__ssh_conn" ]; then
  __cip=$(printf '%s' "$__ssh_conn" | awk '{print $1}')
  __cport=$(printf '%s' "$__ssh_conn" | awk '{print $2}')
  __sip=$(printf '%s' "$__ssh_conn" | awk '{print $3}')
  __sport=$(printf '%s' "$__ssh_conn" | awk '{print $4}')
  if [ -n "$__cip" ] && [ -n "$__sport" ]; then
    __excl="not (host $__cip and port $__cport and host $__sip and port $__sport)"
  fi
fi
`)
	}

	nsPrefix := ""
	if containerPID > 0 {
		nsPrefix = fmt.Sprintf("nsenter -t %d -n ", containerPID)
	}
	timeoutPrefix := fmt.Sprintf("timeout %d ", maxDur)

	switch engine {
	case "tcpdump":
		sb.WriteString(fmt.Sprintf("__user_bpf=%s\n", shellQuote(bpf)))
		sb.WriteString(`
if [ -n "$__excl" ] && [ -n "$__user_bpf" ]; then
  __bpf="(($__user_bpf) and $__excl)"
elif [ -n "$__user_bpf" ]; then
  __bpf="($__user_bpf)"
elif [ -n "$__excl" ]; then
  __bpf="($__excl)"
else
  __bpf=""
fi
`)
		sb.WriteString(fmt.Sprintf(`
if command -v timeout >/dev/null 2>&1; then
  if [ -n "$__bpf" ]; then
    exec %s%stcpdump -U -n -s %d -c %d -i %s -w - "$__bpf"
  else
    exec %s%stcpdump -U -n -s %d -c %d -i %s -w -
  fi
else
  if [ -n "$__bpf" ]; then
    exec %stcpdump -U -n -s %d -c %d -i %s -w - "$__bpf"
  else
    exec %stcpdump -U -n -s %d -c %d -i %s -w -
  fi
fi
`, nsPrefix, timeoutPrefix, snaplen, maxPackets, shellQuote(iface),
			nsPrefix, timeoutPrefix, snaplen, maxPackets, shellQuote(iface),
			nsPrefix, snaplen, maxPackets, shellQuote(iface),
			nsPrefix, snaplen, maxPackets, shellQuote(iface)))

	case "dumpcap", "tshark":
		bin := engine
		extraFmt := "-P"
		if bin == "tshark" {
			extraFmt = "-F pcap"
		}
		sb.WriteString(fmt.Sprintf("__user_bpf=%s\n", shellQuote(bpf)))
		sb.WriteString(`
if [ -n "$__excl" ] && [ -n "$__user_bpf" ]; then
  __bpf="($__user_bpf) and $__excl"
elif [ -n "$__user_bpf" ]; then
  __bpf="$__user_bpf"
else
  __bpf="$__excl"
fi
if [ -n "$__bpf" ]; then
  exec ` + nsPrefix + bin + fmt.Sprintf(" -i %s %s -s %d -c %d -a duration:%d -f \"$__bpf\" -w -", shellQuote(iface), extraFmt, snaplen, maxPackets, maxDur) + `
else
  exec ` + nsPrefix + bin + fmt.Sprintf(" -i %s %s -s %d -c %d -a duration:%d -w -", shellQuote(iface), extraFmt, snaplen, maxPackets, maxDur) + `
fi
`)

	default: // python3_af_packet
		b64 := base64.StdEncoding.EncodeToString([]byte(pythonAFPacketScript))
		exFlag := "0"
		if excludeSSH {
			exFlag = "1"
		}
		sb.WriteString(fmt.Sprintf(`
__py_b64=%s
exec %spython3 -u -c "import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<webops-cap>', 'exec'))" "$__py_b64" %s %d %d %d %s %s
`, shellQuote(b64), nsPrefix, shellQuote(iface), snaplen, maxPackets, maxDur, shellQuote(exFlag), shellQuote(bpf)))
	}
	return sb.String()
}

func (m *Manager) runCaptureLoop(
	ctx context.Context,
	lc *liveCapture,
	host *model.Host,
	wrappedCmd, wrappedStdin string,
	maxPackets int,
	maxBytes int64,
) {
	defer func() {
		m.mu.Lock()
		delete(m.activeCaps, lc.record.ID)
		m.mu.Unlock()
		_ = m.updateCaptureMeta(lc.record)
	}()

	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		lc.finish("error", fmt.Sprintf("SSH connect failed: %v", err))
		return
	}
	sess, err := client.NewSession()
	if err != nil {
		m.sshMgr.Invalidate(host.ID)
		client, err = m.sshMgr.GetClient(ctx, host)
		if err != nil {
			lc.finish("error", fmt.Sprintf("SSH reconnect failed: %v", err))
			return
		}
		sess, err = client.NewSession()
		if err != nil {
			lc.finish("error", fmt.Sprintf("open SSH session: %v", err))
			return
		}
	}
	defer sess.Close()

	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		lc.finish("error", fmt.Sprintf("stdout pipe: %v", err))
		return
	}
	var stderrBuf bytes.Buffer
	sess.Stderr = &stderrBuf

	if err := sess.Start(wrappedCmd); err != nil {
		lc.finish("error", fmt.Sprintf("start capture process: %v", err))
		return
	}

	// Terminate remote capture cleanly when stopped or timed out
	stopWatchDone := make(chan struct{})
	go func() {
		select {
		case <-lc.stopCh:
			_ = sess.Signal(ssh.SIGTERM)
			time.Sleep(300 * time.Millisecond)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGTERM)
			time.Sleep(300 * time.Millisecond)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		case <-stopWatchDone:
		}
	}()
	defer close(stopWatchDone)

	// Open local .pcap file for Wireshark-compatible persistence
	outFile, err := os.OpenFile(lc.record.FilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		lc.finish("error", fmt.Sprintf("create pcap file: %v", err))
		return
	}
	defer outFile.Close()

	pr, err := NewPacketReader(stdout)
	if err != nil {
		_ = sess.Wait()
		errTxt := strings.TrimSpace(stderrBuf.String())
		if errTxt != "" {
			lc.finish("error", fmt.Sprintf("%s (%v)", errTxt, err))
		} else {
			lc.finish("error", fmt.Sprintf("failed to read capture stream: %v", err))
		}
		return
	}

	pw := NewPCAPWriter(outFile, pr.Snaplen(), pr.LinkType())
	if err := pw.WriteHeader(); err != nil {
		lc.finish("error", fmt.Sprintf("write pcap header: %v", err))
		return
	}

	lc.mu.Lock()
	lc.record.LinkType = pr.LinkType()
	lc.mu.Unlock()

	dis := NewDissector()
	var totalBytes int64 = 24
	count := 0
	stoppedManually := false

	for count < maxPackets && totalBytes < maxBytes {
		raw, rerr := pr.Next()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			select {
			case <-lc.stopCh:
				stoppedManually = true
			default:
			}
			break
		}
		if err := pw.WritePacket(raw.Timestamp, raw.Data, raw.OriginalLen); err != nil {
			break
		}
		count++
		totalBytes += int64(16 + len(raw.Data))
		pkt := dis.Dissect(raw, false)

		lc.mu.Lock()
		lc.record.PacketCount = count
		lc.record.ByteCount = totalBytes
		lc.mu.Unlock()

		lc.publish(CaptureEvent{
			Type:   "packet",
			Packet: pkt,
		})
	}

	// Ensure remote process exits
	select {
	case <-lc.stopCh:
		stoppedManually = true
	default:
	}
	_ = sess.Signal(ssh.SIGTERM)
	_ = sess.Close()
	_ = sess.Wait()

	finalStatus := "completed"
	if stoppedManually {
		finalStatus = "stopped"
	}
	lc.finish(finalStatus, "")
}

// StopCapture terminates a running capture by ID.
func (m *Manager) StopCapture(id string) bool {
	m.mu.RLock()
	lc, ok := m.activeCaps[id]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	lc.Stop()
	return true
}

// GetLiveCapture returns the active capture handle if still running.
func (m *Manager) GetLiveCapture(id string) (*liveCapture, bool) {
	m.mu.RLock()
	lc, ok := m.activeCaps[id]
	m.mu.RUnlock()
	return lc, ok
}

// ImportUploadedCapture validates and persists an uploaded Wireshark .pcap/.pcapng file.
func (m *Manager) ImportUploadedCapture(filename string, r io.Reader, maxBytes int64, username string) (*CaptureRecord, error) {
	if maxBytes <= 0 {
		maxBytes = 50 * 1024 * 1024
	}
	capID := uuid.NewString()
	tmpPath := filepath.Join(m.captureDir, capID+".upload.tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	limited := io.LimitReader(r, maxBytes+1)
	written, copyErr := io.Copy(f, limited)
	_ = f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("read upload: %w", copyErr)
	}
	if written > maxBytes {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("capture file exceeds maximum limit (%d MB)", maxBytes/(1024*1024))
	}

	// Validate header and scan packet count & link type
	vf, err := os.Open(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	pr, err := NewPacketReader(vf)
	if err != nil {
		_ = vf.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("invalid Wireshark capture file: %w", err)
	}
	pktCount := 0
	var firstTS, lastTS time.Time
	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		if pktCount == 0 {
			firstTS = raw.Timestamp
		}
		lastTS = raw.Timestamp
		pktCount++
	}
	format := pr.Format()
	linkType := pr.LinkType()
	_ = vf.Close()

	ext := ".pcap"
	if format == "pcapng" {
		ext = ".pcapng"
	}
	finalPath := filepath.Join(m.captureDir, capID+ext)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	name := strings.TrimSpace(filepath.Base(filename))
	if name == "" || name == "." || name == "/" {
		name = "uploaded" + ext
	}
	now := time.Now().UTC()
	var durMs int64
	if !firstTS.IsZero() && lastTS.After(firstTS) {
		durMs = lastTS.Sub(firstTS).Milliseconds()
	}

	rec := &CaptureRecord{
		ID:          capID,
		Name:        name,
		HostID:      "",
		HostName:    "Local Upload",
		Source:      "upload",
		Interface:   "-",
		Engine:      "upload",
		Status:      "completed",
		PacketCount: pktCount,
		ByteCount:   written,
		DurationMs:  durMs,
		FilePath:    finalPath,
		FileFormat:  format,
		LinkType:    linkType,
		CreatedBy:   username,
		CreatedAt:   now,
		FinishedAt:  now,
	}
	if err := m.saveCaptureMeta(rec); err != nil {
		_ = os.Remove(finalPath)
		return nil, err
	}
	return rec, nil
}
