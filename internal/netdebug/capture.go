package netdebug

import (
	"bytes"
	"context"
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

	"webops/internal/i18n"
	"webops/internal/model"
)

// CaptureEvent is pushed over WebSocket to live capture subscribers.
type CaptureEvent struct {
	Type    string           `json:"type"` // "packet" | "packets" | "status" | "error" | "done"
	Packet  *DecodedPacket   `json:"packet,omitempty"`
	Packets []*DecodedPacket `json:"packets,omitempty"`
	Record  *CaptureRecord   `json:"record,omitempty"`
	Message string           `json:"message,omitempty"`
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
	ch := make(chan CaptureEvent, 1024)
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

func (lc *liveCapture) RecordCopy() CaptureRecord {
	lc.mu.RLock()
	cp := *lc.record
	lc.mu.RUnlock()
	return cp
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

func (lc *liveCapture) finish(status, errMsg string, onPersist func(*CaptureRecord)) {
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
	lc.mu.Unlock()

	// Persist final record to SQLite BEFORE notifying subscribers so immediate GET /captures
	// and GET /packets calls always see the final packetCount and flushed file.
	if onPersist != nil {
		onPersist(&recCopy)
	}

	ev := CaptureEvent{
		Type:    "done",
		Record:  &recCopy,
		Message: errMsg,
	}
	lc.mu.Lock()
	for ch := range lc.subs {
		// Never drop the terminal "done" event when a slow subscriber's buffer is full:
		// evict one queued packet to guarantee delivery.
		select {
		case ch <- ev:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
		close(ch)
		delete(lc.subs, ch)
	}
	lc.mu.Unlock()
}

// StartCapture launches a live agentless packet capture over SSH with automatic multi-tier fallback:
// tcpdump -> dumpcap -> tshark -> embedded pure-Go AF_PACKET raw socket (zero host-tool / python dependency).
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
		// Auto-scale default byte cap with maxPackets & snaplen so high packet limits (e.g. 20000)
		// are not prematurely cut off at 25 MB before reaching maxPackets.
		needMB := (maxPackets*(snaplen+64))/(1024*1024) + 10
		if needMB < 25 {
			needMB = 25
		}
		if needMB > 128 {
			needMB = 128
		}
		maxBytesMB = needMB
	}
	if maxBytesMB > 128 {
		maxBytesMB = 128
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
	if useSudo && !toolsReport.IsRoot && toolsReport.SudoError != "" {
		if toolsReport.OS == "darwin" {
			return nil, fmt.Errorf("%s", i18n.L(lang,
				fmt.Sprintf("sudo 提权失败（%s）。请在右上角「工具链状态」或「主机管理」中为该 macOS 主机填写 sudo 密码，或配置免密 sudo（NOPASSWD），或取消勾选 sudo（若已授权 /dev/bpf 读取权限）。", toolsReport.SudoError),
				fmt.Sprintf("sudo escalation failed (%s). Save the sudo password in Host Tools or Hosts, configure NOPASSWD sudo, or uncheck sudo if /dev/bpf is readable.", toolsReport.SudoError),
			))
		}
		return nil, fmt.Errorf("%s", i18n.L(lang,
			fmt.Sprintf("sudo 提权失败（%s）。请在右上角「工具链状态」或「主机管理」中为该主机填写登录/sudo 密码，或配置免密 sudo（NOPASSWD），或使用 root 登录。", toolsReport.SudoError),
			fmt.Sprintf("sudo escalation failed (%s). Save a sudo password in Host Tools or Hosts, configure NOPASSWD sudo, or connect as root.", toolsReport.SudoError),
		))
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

	engine := toolsReport.CaptureEngine
	if req.Engine == "go_helper" {
		if toolsReport.OS == "darwin" {
			engine = "go_bpf"
		} else {
			engine = "go_af_packet"
		}
	} else if containerPID > 0 && engine != "go_af_packet" && engine != "go_bpf" {
		// If capturing inside a container netns and host lacks `nsenter`, transparently switch to
		// embedded pure-Go capture which enters /proc/<pid>/ns/net directly via SYS_SETNS!
		hasNsenter := false
		for _, t := range toolsReport.Tools {
			if t.Name == "nsenter" && t.Available {
				hasNsenter = true
				break
			}
		}
		if !hasNsenter && toolsReport.GoHelperAvailable && toolsReport.OS == "linux" {
			engine = "go_af_packet"
		}
	}

	helperPath := ""
	if engine == "go_af_packet" || engine == "go_bpf" {
		hp, _, herr := m.EnsureRemoteHelper(ctx, host)
		if herr != nil || hp == "" {
			return nil, fmt.Errorf("Go capture helper unavailable on %s: %v", host.Name, herr)
		}
		helperPath = hp
	}

	if engine == "none" {
		return nil, fmt.Errorf("host %s has neither tcpdump/dumpcap/tshark nor an embedded Go helper for its architecture; use Tool Installer first", host.Name)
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

	remoteCmd := buildRemoteCaptureScript(engine, helperPath, iface, containerPID, snaplen, maxPackets, maxDur, excludeSSH, bpf)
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

func buildRemoteCaptureScript(engine, helperPath, iface string, containerPID, snaplen, maxPackets, maxDur int, excludeSSH bool, bpf string) string {
	var sb strings.Builder
	// Ensure Homebrew/sbin directories are in PATH for non-login SSH shells and preserve SSH_CONNECTION across sudo.
	sb.WriteString(`
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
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
		sb.WriteString(fmt.Sprintf("__user_bpf=%s\n__iface=%s\n", shellQuote(bpf), shellQuote(iface)))
		sb.WriteString(`
# macOS tcpdump does not support "-i any"; resolve the primary active interface (e.g. en0)
if [ "$(uname -s 2>/dev/null)" = "Darwin" ] && [ "$__iface" = "any" ]; then
  __def=$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
  if [ -n "$__def" ]; then
    __iface="$__def"
  else
    __iface="en0"
  fi
fi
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
    exec %s%stcpdump -U -n -s %d -c %d -i "$__iface" -w - "$__bpf"
  else
    exec %s%stcpdump -U -n -s %d -c %d -i "$__iface" -w -
  fi
elif command -v gtimeout >/dev/null 2>&1; then
  if [ -n "$__bpf" ]; then
    exec %sgtimeout %d tcpdump -U -n -s %d -c %d -i "$__iface" -w - "$__bpf"
  else
    exec %sgtimeout %d tcpdump -U -n -s %d -c %d -i "$__iface" -w -
  fi
else
  (sleep %d; kill -TERM $$ 2>/dev/null || true) >/dev/null 2>&1 &
  if [ -n "$__bpf" ]; then
    exec %stcpdump -U -n -s %d -c %d -i "$__iface" -w - "$__bpf"
  else
    exec %stcpdump -U -n -s %d -c %d -i "$__iface" -w -
  fi
fi
`, nsPrefix, timeoutPrefix, snaplen, maxPackets,
			nsPrefix, timeoutPrefix, snaplen, maxPackets,
			nsPrefix, maxDur, snaplen, maxPackets,
			nsPrefix, maxDur, snaplen, maxPackets,
			maxDur,
			nsPrefix, snaplen, maxPackets,
			nsPrefix, snaplen, maxPackets))

	case "dumpcap", "tshark":
		bin := engine
		extraFmt := "-P"
		if bin == "tshark" {
			extraFmt = "-F pcap"
		}
		sb.WriteString(fmt.Sprintf("__user_bpf=%s\n__iface=%s\n", shellQuote(bpf), shellQuote(iface)))
		sb.WriteString(`
if [ "$(uname -s 2>/dev/null)" = "Darwin" ] && [ "$__iface" = "any" ]; then
  __def=$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
  __iface="${__def:-en0}"
fi
if [ -n "$__excl" ] && [ -n "$__user_bpf" ]; then
  __bpf="($__user_bpf) and $__excl"
elif [ -n "$__user_bpf" ]; then
  __bpf="$__user_bpf"
else
  __bpf="$__excl"
fi
if [ -n "$__bpf" ]; then
  exec ` + nsPrefix + bin + fmt.Sprintf(` -i "$__iface" %s -s %d -c %d -a duration:%d -f "$__bpf" -w -`, extraFmt, snaplen, maxPackets, maxDur) + `
else
  exec ` + nsPrefix + bin + fmt.Sprintf(` -i "$__iface" %s -s %d -c %d -a duration:%d -w -`, extraFmt, snaplen, maxPackets, maxDur) + `
fi
`)

	default: // go_af_packet (Linux) / go_bpf (macOS)
		exFlag := "0"
		if excludeSSH {
			exFlag = "1"
		}
		netnsArg := ""
		if containerPID > 0 {
			netnsArg = fmt.Sprintf("--netns-pid %d ", containerPID)
		}
		sb.WriteString(fmt.Sprintf("\nexec %s capture %s%s %d %d %d %s %s\n",
			shellQuote(helperPath), netnsArg, shellQuote(iface), snaplen, maxPackets, maxDur, shellQuote(exFlag), shellQuote(bpf)))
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
	persistFinal := func(rec *CaptureRecord) {
		_ = m.updateCaptureMeta(rec)
		m.mu.Lock()
		delete(m.activeCaps, rec.ID)
		m.mu.Unlock()
	}
	defer func() {
		// Safety net if runCaptureLoop exits without calling lc.finish
		recCopy := lc.RecordCopy()
		if recCopy.Status == "running" {
			lc.finish("stopped", "", persistFinal)
		} else {
			persistFinal(&recCopy)
		}
	}()

	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		lc.finish("error", fmt.Sprintf("SSH connect failed: %v", err), persistFinal)
		return
	}
	sess, err := client.NewSession()
	if err != nil {
		m.sshMgr.Invalidate(host.ID)
		client, err = m.sshMgr.GetClient(ctx, host)
		if err != nil {
			lc.finish("error", fmt.Sprintf("SSH reconnect failed: %v", err), persistFinal)
			return
		}
		sess, err = client.NewSession()
		if err != nil {
			lc.finish("error", fmt.Sprintf("open SSH session: %v", err), persistFinal)
			return
		}
	}
	defer sess.Close()

	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		lc.finish("error", fmt.Sprintf("stdout pipe: %v", err), persistFinal)
		return
	}
	var stderrBuf bytes.Buffer
	sess.Stderr = &stderrBuf

	if err := sess.Start(wrappedCmd); err != nil {
		lc.finish("error", fmt.Sprintf("start capture process: %v", err), persistFinal)
		return
	}

	// Terminate remote capture cleanly when stopped or timed out
	stopWatchDone := make(chan struct{})
	go func() {
		select {
		case <-lc.stopCh:
			_ = sess.Signal(ssh.SIGINT)
			_ = sess.Signal(ssh.SIGTERM)
			time.Sleep(200 * time.Millisecond)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGINT)
			_ = sess.Signal(ssh.SIGTERM)
			time.Sleep(200 * time.Millisecond)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		case <-stopWatchDone:
		}
	}()
	defer close(stopWatchDone)

	// Open local .pcap file for Wireshark-compatible persistence
	outFile, err := os.OpenFile(lc.record.FilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		lc.finish("error", fmt.Sprintf("create pcap file: %v", err), persistFinal)
		return
	}
	outFileClosed := false
	closeOutFile := func() {
		if !outFileClosed {
			outFileClosed = true
			_ = outFile.Sync()
			_ = outFile.Close()
		}
	}
	defer closeOutFile()

	pr, err := NewPacketReader(stdout)
	if err != nil {
		_ = sess.Wait()
		closeOutFile()
		errTxt := strings.TrimSpace(stderrBuf.String())
		if errTxt != "" {
			lc.finish("error", fmt.Sprintf("%s (%v)", errTxt, err), persistFinal)
		} else {
			lc.finish("error", fmt.Sprintf("failed to read capture stream: %v", err), persistFinal)
		}
		return
	}

	pw := NewPCAPWriter(outFile, pr.Snaplen(), pr.LinkType())
	if err := pw.WriteHeader(); err != nil {
		closeOutFile()
		lc.finish("error", fmt.Sprintf("write pcap header: %v", err), persistFinal)
		return
	}

	lc.mu.Lock()
	lc.record.LinkType = pr.LinkType()
	lc.mu.Unlock()

	dis := NewDissector()
	var totalBytes int64 = 24
	count := 0
	stoppedManually := false
	lastStatusPush := time.Now()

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
		recCopy := *lc.record
		lc.mu.Unlock()

		lc.publish(CaptureEvent{
			Type:   "packet",
			Packet: pkt,
		})

		// Push periodic authoritative status snapshots so slow WS clients & dropdowns
		// always display exact live PacketCount / ByteCount even under burst rates.
		if count%500 == 0 || time.Since(lastStatusPush) >= 400*time.Millisecond {
			lastStatusPush = time.Now()
			lc.publish(CaptureEvent{
				Type:   "status",
				Record: &recCopy,
			})
		}
	}

	// Flush and close PCAP file BEFORE broadcasting "done" so readers see every packet on disk.
	closeOutFile()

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
	lc.finish(finalStatus, "", persistFinal)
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
