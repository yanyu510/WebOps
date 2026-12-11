package sshmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
)

type HostKeyMismatchError struct {
	HostID      string
	ExpectedFP  string
	PresentedFP string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("SSH host key fingerprint mismatch (expected %s, got %s)", e.ExpectedFP, e.PresentedFP)
}

type pooledClient struct {
	client   *ssh.Client
	hostID   string
	lastUsed time.Time
	mu       sync.Mutex
	closed   bool
}

type Manager struct {
	store *db.Store
	vault *crypto.Vault

	mu    sync.RWMutex
	pool  map[string]*pooledClient
	stopC chan struct{}

	transferMu      sync.Mutex
	activeTransfers map[string]*transferControl
}

func NewManager(store *db.Store, vault *crypto.Vault) *Manager {
	m := &Manager{
		store:           store,
		vault:           vault,
		pool:            make(map[string]*pooledClient),
		stopC:           make(chan struct{}),
		activeTransfers: make(map[string]*transferControl),
	}
	go m.keepaliveLoop()
	return m
}

func (m *Manager) Close() {
	close(m.stopC)
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, pc := range m.pool {
		pc.mu.Lock()
		pc.closed = true
		_ = pc.client.Close()
		pc.mu.Unlock()
		delete(m.pool, id)
	}
}

func (m *Manager) Invalidate(hostID string) {
	m.mu.Lock()
	pc, ok := m.pool[hostID]
	if ok {
		delete(m.pool, hostID)
	}
	m.mu.Unlock()
	if ok {
		pc.mu.Lock()
		pc.closed = true
		_ = pc.client.Close()
		pc.mu.Unlock()
	}
}

func (m *Manager) keepaliveLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopC:
			return
		case <-ticker.C:
			m.mu.RLock()
			items := make([]*pooledClient, 0, len(m.pool))
			for _, pc := range m.pool {
				items = append(items, pc)
			}
			m.mu.RUnlock()

			for _, pc := range items {
				pc.mu.Lock()
				if pc.closed {
					pc.mu.Unlock()
					continue
				}
				// Evict idle connections older than 10 minutes
				if time.Since(pc.lastUsed) > 10*time.Minute {
					pc.closed = true
					_ = pc.client.Close()
					pc.mu.Unlock()
					m.mu.Lock()
					if cur, ok := m.pool[pc.hostID]; ok && cur == pc {
						delete(m.pool, pc.hostID)
					}
					m.mu.Unlock()
					continue
				}
				_, _, err := pc.client.SendRequest("keepalive@openssh.com", true, nil)
				pc.mu.Unlock()
				if err != nil {
					m.Invalidate(pc.hostID)
				}
			}
		}
	}
}

func (m *Manager) GetClient(ctx context.Context, host *model.Host) (*ssh.Client, error) {
	m.mu.RLock()
	pc, ok := m.pool[host.ID]
	m.mu.RUnlock()

	if ok {
		pc.mu.Lock()
		if !pc.closed {
			// Verify connection is alive with a bounded 5s timeout so half-open sockets never block forever
			kaErrC := make(chan error, 1)
			go func(c *ssh.Client) {
				_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
				kaErrC <- err
			}(pc.client)
			var err error
			select {
			case err = <-kaErrC:
			case <-time.After(5 * time.Second):
				err = errors.New("ssh keepalive timeout")
			case <-ctx.Done():
				err = ctx.Err()
			}
			if err == nil {
				pc.lastUsed = time.Now()
				c := pc.client
				pc.mu.Unlock()
				return c, nil
			}
		}
		pc.mu.Unlock()
		m.Invalidate(host.ID)
	}

	client, err := m.dial(ctx, host)
	if err != nil {
		return nil, err
	}

	newPC := &pooledClient{
		client:   client,
		hostID:   host.ID,
		lastUsed: time.Now(),
	}
	m.mu.Lock()
	if old, exists := m.pool[host.ID]; exists {
		go func(o *pooledClient) {
			o.mu.Lock()
			o.closed = true
			_ = o.client.Close()
			o.mu.Unlock()
		}(old)
	}
	m.pool[host.ID] = newPC
	m.mu.Unlock()
	return client, nil
}

func (m *Manager) dial(ctx context.Context, host *model.Host) (*ssh.Client, error) {
	authMethods, err := m.buildAuthMethods(host)
	if err != nil {
		return nil, err
	}
	if len(authMethods) == 0 {
		return nil, errors.New("no valid SSH authentication method configured for host")
	}

	port := host.Port
	if port <= 0 {
		port = 22
	}
	user := host.Username
	if user == "" {
		user = "root"
	}

	hostKeyCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if host.HostKeyFingerprint == "" {
			// TOFU: Trust on first use and persist fingerprint for saved hosts
			host.HostKeyFingerprint = fp
			if host.ID != "" {
				_ = m.store.UpdateHostFingerprint(host.ID, fp)
			}
			return nil
		}
		if host.HostKeyFingerprint != fp {
			return &HostKeyMismatchError{
				HostID:      host.ID,
				ExpectedFP:  host.HostKeyFingerprint,
				PresentedFP: fp,
			}
		}
		return nil
	}

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
	}

	addr := net.JoinHostPort(host.Host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}

	// Ensure handshake respects context deadline
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	// Clear deadline after handshake completes
	_ = conn.SetDeadline(time.Time{})

	return ssh.NewClient(sshConn, chans, reqs), nil
}

func (m *Manager) buildAuthMethods(host *model.Host) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod

	if host.AuthType == "key" || host.SSHKeyID != "" {
		if host.SSHKeyID != "" {
			keyRecord, err := m.store.GetSSHKey(host.SSHKeyID)
			if err != nil {
				return nil, fmt.Errorf("load ssh key: %w", err)
			}
			privPEM, err := m.vault.Decrypt(keyRecord.PrivateKeyEnc)
			if err != nil {
				return nil, fmt.Errorf("decrypt ssh key: %w", err)
			}
			var signer ssh.Signer
			if keyRecord.PassphraseEnc != "" {
				pass, err := m.vault.Decrypt(keyRecord.PassphraseEnc)
				if err != nil {
					return nil, fmt.Errorf("decrypt key passphrase: %w", err)
				}
				signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privPEM), []byte(pass))
				if err != nil {
					return nil, fmt.Errorf("parse encrypted private key: %w", err)
				}
			} else {
				signer, err = ssh.ParsePrivateKey([]byte(privPEM))
				if err != nil {
					return nil, fmt.Errorf("parse private key: %w", err)
				}
			}
			methods = append(methods, ssh.PublicKeys(signer))
		}
	}

	if host.PasswordEnc != "" {
		pw, err := m.vault.Decrypt(host.PasswordEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt host password: %w", err)
		}
		if pw != "" {
			methods = append(methods, ssh.Password(pw))
			methods = append(methods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}))
		}
	}

	return methods, nil
}

// ExecOutput runs a command on the host and returns combined stdout, stderr, exit code, and error.
func (m *Manager) ExecOutput(ctx context.Context, host *model.Host, cmd string) (stdout string, stderr string, exitCode int, err error) {
	return m.execOutputWithStdin(ctx, host, cmd, "")
}

// ExecOutputWithStdin runs a command on the host with the given stdin payload.
func (m *Manager) ExecOutputWithStdin(ctx context.Context, host *model.Host, cmd string, stdinData string) (stdout string, stderr string, exitCode int, err error) {
	return m.execOutputWithStdin(ctx, host, cmd, stdinData)
}

func (m *Manager) execOutputWithStdin(ctx context.Context, host *model.Host, cmd string, stdinData string) (stdout string, stderr string, exitCode int, err error) {
	client, err := m.GetClient(ctx, host)
	if err != nil {
		return "", "", -1, err
	}
	sess, err := client.NewSession()
	if err != nil {
		// Stale connection retry once
		m.Invalidate(host.ID)
		client, err = m.GetClient(ctx, host)
		if err != nil {
			return "", "", -1, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return "", "", -1, err
		}
	}
	defer sess.Close()

	if stdinData != "" {
		sess.Stdin = strings.NewReader(stdinData)
	}

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return outBuf.String(), errBuf.String(), -1, ctx.Err()
	case runErr := <-done:
		if runErr != nil {
			var exitErr *ssh.ExitError
			if errors.As(runErr, &exitErr) {
				return outBuf.String(), errBuf.String(), exitErr.ExitStatus(), runErr
			}
			return outBuf.String(), errBuf.String(), -1, runErr
		}
		return outBuf.String(), errBuf.String(), 0, nil
	}
}

type TestResult struct {
	Success     bool   `json:"success"`
	LatencyMs   int64  `json:"latencyMs"`
	Hostname    string `json:"hostname"`
	OSInfo      string `json:"osInfo"`
	Kernel      string `json:"kernel"`
	Fingerprint string `json:"fingerprint"`
	Error       string `json:"error,omitempty"`
}

func (m *Manager) TestConnection(ctx context.Context, host *model.Host) *TestResult {
	start := time.Now()
	tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	out, stderr, code, err := m.ExecOutput(tctx, host, `hostname; uname -sr; if [ -f /etc/os-release ]; then grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"'; else uname -s; fi`)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		errMsg := err.Error()
		if strings.TrimSpace(stderr) != "" {
			errMsg = fmt.Sprintf("%s (%s)", errMsg, strings.TrimSpace(stderr))
		}
		_ = m.store.UpdateHostStatus(host.ID, "offline", errMsg, nil)
		return &TestResult{
			Success:   false,
			LatencyMs: latency,
			Error:     errMsg,
		}
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	res := &TestResult{
		Success:     code == 0,
		LatencyMs:   latency,
		Fingerprint: host.HostKeyFingerprint,
	}
	if len(lines) > 0 {
		res.Hostname = strings.TrimSpace(lines[0])
	}
	if len(lines) > 1 {
		res.Kernel = strings.TrimSpace(lines[1])
	}
	if len(lines) > 2 {
		res.OSInfo = strings.TrimSpace(lines[2])
	}

	_ = m.store.UpdateHostStatus(host.ID, "online", "", &db.HostSystemInfo{
		OSInfo:     res.OSInfo,
		KernelInfo: res.Kernel,
	})
	return res
}

// TestAdHocConnection tests SSH connectivity for an unsaved (or edited) host without modifying DB or pool state.
func (m *Manager) TestAdHocConnection(ctx context.Context, host *model.Host) *TestResult {
	start := time.Now()
	tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	// Ensure dial() will not persist fingerprint or interact with DB
	probeHost := *host
	probeHost.ID = ""

	client, err := m.dial(tctx, &probeHost)
	if err != nil {
		return &TestResult{
			Success:   false,
			LatencyMs: time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return &TestResult{
			Success:   false,
			LatencyMs: time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}
	}
	defer sess.Close()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf

	cmd := `hostname; uname -sr; if [ -f /etc/os-release ]; then grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"'; else uname -s; fi`
	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	var runErr error
	select {
	case <-tctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		runErr = tctx.Err()
	case runErr = <-done:
	}

	latency := time.Since(start).Milliseconds()
	if runErr != nil {
		errMsg := runErr.Error()
		if strings.TrimSpace(errBuf.String()) != "" {
			errMsg = fmt.Sprintf("%s (%s)", errMsg, strings.TrimSpace(errBuf.String()))
		}
		return &TestResult{
			Success:   false,
			LatencyMs: latency,
			Error:     errMsg,
		}
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	res := &TestResult{
		Success:     true,
		LatencyMs:   latency,
		Fingerprint: probeHost.HostKeyFingerprint,
	}
	if len(lines) > 0 {
		res.Hostname = strings.TrimSpace(lines[0])
	}
	if len(lines) > 1 {
		res.Kernel = strings.TrimSpace(lines[1])
	}
	if len(lines) > 2 {
		res.OSInfo = strings.TrimSpace(lines[2])
	}
	return res
}

func (m *Manager) ListSystemdServices(ctx context.Context, host *model.Host) ([]model.ServiceStatus, error) {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := `if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --all --no-pager --no-legend --plain | head -n 120
else
  echo "__NO_SYSTEMD__"
fi`
	out, _, _, err := m.ExecOutput(tctx, host, cmd)
	if err != nil {
		return nil, err
	}
	if strings.Contains(out, "__NO_SYSTEMD__") {
		return []model.ServiceStatus{}, nil
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	services := make([]model.ServiceStatus, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Strip leading bullet character if present
		line = strings.TrimLeft(line, "●* ")
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		desc := ""
		if len(fields) > 4 {
			desc = strings.Join(fields[4:], " ")
		}
		services = append(services, model.ServiceStatus{
			Name:        fields[0],
			LoadState:   fields[1],
			ActiveState: fields[2],
			SubState:    fields[3],
			Description: desc,
		})
	}
	return services, nil
}

func (m *Manager) ControlSystemdService(ctx context.Context, host *model.Host, serviceName, action string) (string, error) {
	switch action {
	case "start", "stop", "restart", "reload", "enable", "disable", "status":
	default:
		return "", fmt.Errorf("invalid service action: %s", action)
	}
	// Strict service name validation to prevent shell injection
	for _, r := range serviceName {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@') {
			return "", fmt.Errorf("invalid service name: %s", serviceName)
		}
	}
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := fmt.Sprintf("systemctl %s %s 2>&1 || true", action, serviceName)
	useSudo := action != "status" && strings.TrimSpace(host.Username) != "root"
	out, stderr, _, err := m.ExecOutputWithSudo(tctx, host, cmd, useSudo)
	if err != nil {
		return out + stderr, err
	}
	return strings.TrimSpace(out + stderr), nil
}

// FetchShellHistory reads recent commands from the remote host's shell history files
// (~/.bash_history, ~/.zsh_history, ~/.ash_history, ~/.sh_history) in reverse chronological
// order (most recent first) and deduplicates them.
func (m *Manager) FetchShellHistory(ctx context.Context, host *model.Host, limit int) ([]string, error) {
	if limit <= 0 || limit > 500 {
		limit = 300
	}
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	cmd := fmt.Sprintf(`for f in "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.ash_history" "$HOME/.sh_history"; do
  if [ -r "$f" ]; then tail -n %d "$f" 2>/dev/null; fi
done`, limit*2)
	out, _, _, err := m.ExecOutput(tctx, host, cmd)
	if err != nil {
		return nil, err
	}
	return ParseShellHistoryOutput(out, limit), nil
}

// ParseShellHistoryOutput parses bash/zsh/ash history lines, strips timestamps, reverses to
// most-recent-first, and deduplicates exact commands.
func ParseShellHistoryOutput(raw string, limit int) []string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	res := make([]string, 0, min(len(lines), limit))
	seen := make(map[string]struct{})

	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		// Skip bash HISTTIMEFORMAT timestamp lines like "#1700000000"
		if strings.HasPrefix(line, "#") {
			rest := strings.TrimSpace(line[1:])
			if rest != "" && isAllDigits(rest) {
				continue
			}
		}
		// Strip zsh extended history prefix ": 1700000000:0;actual cmd"
		if strings.HasPrefix(line, ": ") {
			if semi := strings.IndexByte(line, ';'); semi > 2 && semi < 32 {
				line = strings.TrimSpace(line[semi+1:])
			}
		}
		if line == "" {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		res = append(res, line)
		if limit > 0 && len(res) >= limit {
			break
		}
	}
	return res
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
