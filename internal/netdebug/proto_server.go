package netdebug

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"webops/internal/model"
)

type protoServerControl struct {
	mu      sync.Mutex
	session *ProtoServerSession
	cancel  context.CancelFunc
}

func (pc *protoServerControl) Stop() {
	if pc.cancel != nil {
		pc.cancel()
	}
}

func normalizeProtoServerConfig(req ProtoServerRequest) (map[string]any, string, string, string, int, int, error) {
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch proto {
	case "http", "tls", "dns", "sip", "raw":
	default:
		return nil, "", "", "", 0, 0, fmt.Errorf("unsupported protocol: %q (expected http, tls, dns, sip, or raw)", req.Protocol)
	}

	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	switch proto {
	case "http":
		if transport != "https" {
			transport = "http"
		}
	case "tls":
		transport = "tls"
	case "dns":
		if transport != "tcp" {
			transport = "udp"
		}
	case "sip":
		if transport != "tcp" {
			transport = "udp"
		}
	case "raw":
		if transport != "udp" && transport != "ws" {
			transport = "tcp"
		}
	}

	bindAddr := strings.TrimSpace(req.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0"
	}
	if err := ValidateIPOrHost(bindAddr); err != nil {
		return nil, "", "", "", 0, 0, err
	}

	port := req.Port
	if port <= 0 {
		switch proto {
		case "http":
			if transport == "https" {
				port = 18443
			} else {
				port = 18080
			}
		case "tls":
			port = 18443
		case "dns":
			port = 15353
		case "sip":
			port = 5060
		case "raw":
			port = 19090
		}
	}
	if port < 1 || port > 65535 {
		return nil, "", "", "", 0, 0, fmt.Errorf("invalid port: %d", port)
	}

	dur := req.DurationSec
	if dur <= 0 {
		dur = 120
	}
	if dur > 600 {
		dur = 600
	}

	for k, v := range req.Headers {
		if strings.ContainsAny(k+v, "\r\n") {
			return nil, "", "", "", 0, 0, fmt.Errorf("invalid response header characters")
		}
	}

	respCode := req.ResponseCode
	if respCode <= 0 {
		respCode = 200
	}
	if respCode < 100 || respCode > 699 {
		return nil, "", "", "", 0, 0, fmt.Errorf("invalid response status code: %d", respCode)
	}

	cfg := map[string]any{
		"protocol":      proto,
		"transport":     transport,
		"bindAddr":      bindAddr,
		"port":          port,
		"durationSec":   dur,
		"responseCode":  respCode,
		"contentType":   strings.TrimSpace(req.ContentType),
		"responseBody":  req.ResponseBody,
		"headers":       req.Headers,
		"serverName":    strings.TrimSpace(req.ServerName),
		"minTlsVersion": strings.TrimSpace(req.MinTLSVersion),
		"dnsAnswerIp":   strings.TrimSpace(req.DNSAnswerIP),
		"dnsAnswerIpv6": strings.TrimSpace(req.DNSAnswerIPv6),
		"dnsAnswerText": strings.TrimSpace(req.DNSAnswerText),
		"dnsRcode":      strings.TrimSpace(req.DNSRCode),
		"dnsTtl":        req.DNSTTL,
		"serverId":      strings.TrimSpace(req.ServerID),
		"realm":         strings.TrimSpace(req.Realm),
		"serverHeader":  strings.TrimSpace(req.ServerHeader),
		"requireAuth":   req.RequireAuth,
		"username":      strings.TrimSpace(req.Username),
		"password":      req.Password,
		"replyMode":     strings.TrimSpace(req.ReplyMode),
	}
	return cfg, proto, transport, bindAddr, port, dur, nil
}

// StartProtoServer launches an ephemeral protocol mock server (HTTP/HTTPS, TLS, DNS, SIP, TCP/UDP/WS)
// on the target managed host using the embedded Go nethelper, passing all config/secrets strictly via stdin.
func (m *Manager) StartProtoServer(ctx context.Context, host *model.Host, req ProtoServerRequest) (*ProtoServerSession, error) {
	cfgMap, proto, transport, bindAddr, port, dur, err := normalizeProtoServerConfig(req)
	if err != nil {
		return nil, err
	}

	helperPath, _, herr := m.EnsureRemoteHelper(ctx, host)
	if herr != nil || helperPath == "" {
		return nil, fmt.Errorf("protocol server requires embedded Go nethelper (Linux/macOS): %v", herr)
	}

	payloadBytes, err := json.Marshal(cfgMap)
	if err != nil {
		return nil, err
	}
	stdinPayload := string(payloadBytes) + "\n"

	useSudo := port < 1024
	if req.UseSudo != nil {
		useSudo = *req.UseSudo
	}

	inner := fmt.Sprintf("exec %s protosrv", shellQuote(helperPath))
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, stdinPayload, useSudo, "")

	id := uuid.NewString()
	now := time.Now().UTC()
	respCode := req.ResponseCode
	if respCode <= 0 {
		respCode = 200
	}
	sessObj := &ProtoServerSession{
		ID:           id,
		HostID:       host.ID,
		HostName:     host.Name,
		Protocol:     proto,
		Transport:    transport,
		BindAddr:     bindAddr,
		Port:         port,
		ListenAddr:   fmt.Sprintf("%s:%d", bindAddr, port),
		Engine:       "go_helper",
		Status:       "running",
		Messages:     []ProtoServerMessage{},
		StartedAt:    now,
		ExpiresAt:    now.Add(time.Duration(dur) * time.Second),
		ServerID:     strings.TrimSpace(req.ServerID),
		Realm:        strings.TrimSpace(req.Realm),
		RequireAuth:  req.RequireAuth,
		ResponseCode: respCode,
	}

	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(dur+12)*time.Second)
	pc := &protoServerControl{session: sessObj, cancel: cancel}
	m.mu.Lock()
	m.protoServers[id] = pc
	m.mu.Unlock()

	readyCh := make(chan error, 1)
	go func() {
		defer func() {
			time.AfterFunc(5*time.Minute, func() {
				m.mu.Lock()
				delete(m.protoServers, id)
				m.mu.Unlock()
			})
		}()

		client, err := m.sshMgr.GetClient(runCtx, host)
		if err != nil {
			pc.mu.Lock()
			pc.session.Status = "error"
			pc.session.Error = err.Error()
			pc.mu.Unlock()
			readyCh <- err
			return
		}
		sshSess, err := client.NewSession()
		if err != nil {
			pc.mu.Lock()
			pc.session.Status = "error"
			pc.session.Error = err.Error()
			pc.mu.Unlock()
			readyCh <- err
			return
		}
		defer sshSess.Close()

		sshSess.Stdin = strings.NewReader(wrappedStdin)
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
				time.Sleep(250 * time.Millisecond)
				_ = sshSess.Signal(ssh.SIGKILL)
				_ = sshSess.Close()
			case <-watchDone:
			}
		}()
		defer close(watchDone)

		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		signaled := false

		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			pc.mu.Lock()
			if strings.HasPrefix(line, "READY ") {
				fields := strings.Fields(line)
				if len(fields) >= 4 {
					pc.session.ListenAddr = fields[3]
				}
				if !signaled {
					signaled = true
					readyCh <- nil
				}
			} else if strings.HasPrefix(line, "MSG ") {
				var msg ProtoServerMessage
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "MSG ")), &msg); err == nil {
					pc.session.Hits++
					pc.session.Messages = append(pc.session.Messages, msg)
					if len(pc.session.Messages) > 200 {
						pc.session.Messages = pc.session.Messages[len(pc.session.Messages)-200:]
					}
				}
			}
			pc.mu.Unlock()
		}

		waitErr := sshSess.Wait()
		pc.mu.Lock()
		if !signaled {
			errText := strings.TrimSpace(errBuf.String())
			if errText == "" && waitErr != nil {
				errText = waitErr.Error()
			}
			if errText == "" {
				errText = "protocol server exited before ready (port may already be in use or permission denied)"
			}
			pc.session.Status = "error"
			pc.session.Error = errText
			readyCh <- fmt.Errorf("%s", errText)
		} else {
			if runCtx.Err() != nil {
				pc.session.Status = "stopped"
			} else {
				pc.session.Status = "completed"
			}
		}
		pc.mu.Unlock()
	}()

	select {
	case err := <-readyCh:
		if err != nil {
			return nil, err
		}
	case <-time.After(9 * time.Second):
		cancel()
		return nil, fmt.Errorf("timed out waiting for %s server to bind %s:%d", strings.ToUpper(proto), bindAddr, port)
	}

	return m.cloneProtoServerSession(pc), nil
}

func (m *Manager) cloneProtoServerSession(pc *protoServerControl) *ProtoServerSession {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	cp := *pc.session
	cp.Messages = make([]ProtoServerMessage, len(pc.session.Messages))
	copy(cp.Messages, pc.session.Messages)
	return &cp
}

func (m *Manager) GetProtoServer(id string) (*ProtoServerSession, bool) {
	m.mu.RLock()
	pc, ok := m.protoServers[id]
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return m.cloneProtoServerSession(pc), true
}

func (m *Manager) ListProtoServers(hostID, protocol string) []*ProtoServerSession {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*ProtoServerSession, 0, len(m.protoServers))
	for _, pc := range m.protoServers {
		cp := m.cloneProtoServerSession(pc)
		if hostID != "" && cp.HostID != hostID {
			continue
		}
		if protocol != "" && cp.Protocol != protocol {
			continue
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

func (m *Manager) StopProtoServer(id string) bool {
	m.mu.RLock()
	pc, ok := m.protoServers[id]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	pc.Stop()
	return true
}

func (m *Manager) ClearProtoServerMessages(id string) bool {
	m.mu.RLock()
	pc, ok := m.protoServers[id]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	pc.mu.Lock()
	pc.session.Messages = []ProtoServerMessage{}
	pc.mu.Unlock()
	return true
}
