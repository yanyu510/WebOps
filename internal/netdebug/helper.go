package netdebug

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"

	"webops/internal/model"
	"webops/internal/netdebug/helperbin"
)

var ErrHelperUnavailable = errors.New("embedded Go nethelper not available for host")

type cachedRemoteHelper struct {
	remotePath string
	arch       string
	hash12     string
	updatedAt  time.Time
}

func (m *Manager) invalidateHelperCache(hostID string) {
	m.helperMu.Lock()
	delete(m.helperCache, hostID)
	m.helperMu.Unlock()
}

// EnsureRemoteHelper checks whether the embedded static Go nethelper is available for the remote
// host's OS/arch, deploys it via SFTP on first use with content-hash caching (avoiding /tmp noexec),
// and returns the executable remote path.
func (m *Manager) EnsureRemoteHelper(ctx context.Context, host *model.Host) (string, string, error) {
	m.helperMu.Lock()
	if c, ok := m.helperCache[host.ID]; ok && time.Since(c.updatedAt) < 30*time.Minute {
		m.helperMu.Unlock()
		return c.remotePath, c.arch, nil
	}
	m.helperMu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	// 1. Detect OS, arch, and HOME in one lightweight SSH RTT
	out, _, _, err := m.sshMgr.ExecOutput(pctx, host, `uname -s; uname -m; printf '%s\n' "${HOME:-}"`)
	if err != nil {
		return "", "", fmt.Errorf("probe host arch: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return "", "", ErrHelperUnavailable
	}
	osName := strings.ToLower(strings.TrimSpace(lines[0]))
	arch := helperbin.NormalizeArch(strings.TrimSpace(lines[1]))
	homeDir := ""
	if len(lines) >= 3 {
		homeDir = strings.TrimSpace(lines[2])
	}
	if (osName != "linux" && osName != "darwin") || arch == "" {
		return "", arch, ErrHelperUnavailable
	}

	binBytes, hash12, ok := helperbin.Get(osName, arch)
	if !ok {
		return "", arch, ErrHelperUnavailable
	}

	binName := "webops-nethelper-" + hash12
	var candidateDirs []string
	if homeDir != "" && homeDir != "/" && strings.HasPrefix(homeDir, "/") {
		candidateDirs = append(candidateDirs, path.Join(homeDir, ".cache", "webops"))
	}
	candidateDirs = append(candidateDirs, "/var/tmp/.webops-bin", "/tmp/.webops-bin")
	if osName == "linux" {
		candidateDirs = append(candidateDirs, "/dev/shm/.webops-bin")
	}

	// 2. Fast-path check if already deployed & executable in any candidate directory
	var checkScript strings.Builder
	for _, d := range candidateDirs {
		p := path.Join(d, binName)
		checkScript.WriteString(fmt.Sprintf("if [ -x %s ] && %s version >/dev/null 2>&1; then printf '%%s\\n' %s; exit 0; fi\n",
			shellQuote(p), shellQuote(p), shellQuote(p)))
	}
	if existing, _, rc, _ := m.sshMgr.ExecOutput(pctx, host, checkScript.String()); rc == 0 {
		existing = strings.TrimSpace(existing)
		if existing != "" {
			m.helperMu.Lock()
			m.helperCache[host.ID] = cachedRemoteHelper{
				remotePath: existing,
				arch:       arch,
				hash12:     hash12,
				updatedAt:  time.Now(),
			}
			m.helperMu.Unlock()
			return existing, arch, nil
		}
	}

	// 3. Deploy via SFTP into the first writable & executable directory
	sshClient, err := m.sshMgr.GetClient(pctx, host)
	if err != nil {
		return "", arch, fmt.Errorf("SSH client for helper deploy: %w", err)
	}
	sftpClient, err := sftp.NewClient(sshClient)
	if err != nil {
		return "", arch, fmt.Errorf("SFTP client for helper deploy: %w", err)
	}
	defer sftpClient.Close()

	var lastErr error
	for _, dir := range candidateDirs {
		if mkErr := sftpClient.MkdirAll(dir); mkErr != nil {
			lastErr = mkErr
			continue
		}
		_ = sftpClient.Chmod(dir, 0o700)

		finalPath := path.Join(dir, binName)
		tmpPath := path.Join(dir, "."+binName+"."+uuid.NewString()[:8]+".tmp")

		f, cErr := sftpClient.OpenFile(tmpPath, 0x241) // O_WRONLY|O_CREATE|O_TRUNC via sftp Create
		if cErr != nil {
			f, cErr = sftpClient.Create(tmpPath)
		}
		if cErr != nil {
			lastErr = cErr
			continue
		}
		if _, wErr := bytes.NewReader(binBytes).WriteTo(f); wErr != nil {
			_ = f.Close()
			_ = sftpClient.Remove(tmpPath)
			lastErr = wErr
			continue
		}
		_ = f.Close()

		if chErr := sftpClient.Chmod(tmpPath, 0o700); chErr != nil {
			_ = sftpClient.Remove(tmpPath)
			lastErr = chErr
			continue
		}
		_ = sftpClient.Remove(finalPath)
		if renErr := sftpClient.Rename(tmpPath, finalPath); renErr != nil {
			_ = sftpClient.Remove(tmpPath)
			lastErr = renErr
			continue
		}

		// Verify executable (catches noexec mount on /tmp or /var/tmp)
		verifyCmd := fmt.Sprintf("%s version >/dev/null 2>&1", shellQuote(finalPath))
		if _, _, vrc, verr := m.sshMgr.ExecOutput(pctx, host, verifyCmd); verr != nil || vrc != 0 {
			_ = sftpClient.Remove(finalPath)
			lastErr = fmt.Errorf("helper not executable in %s (possible noexec mount)", dir)
			continue
		}

		// Best-effort cleanup of older helper versions in the same dir
		cleanCmd := fmt.Sprintf("for f in %s/webops-nethelper-*; do [ \"$f\" = %s ] || rm -f \"$f\" 2>/dev/null || true; done",
			shellQuote(dir), shellQuote(finalPath))
		_, _, _, _ = m.sshMgr.ExecOutput(pctx, host, cleanCmd)

		m.helperMu.Lock()
		m.helperCache[host.ID] = cachedRemoteHelper{
			remotePath: finalPath,
			arch:       arch,
			hash12:     hash12,
			updatedAt:  time.Now(),
		}
		m.helperMu.Unlock()
		return finalPath, arch, nil
	}

	if lastErr != nil {
		return "", arch, fmt.Errorf("deploy Go helper failed: %w", lastErr)
	}
	return "", arch, ErrHelperUnavailable
}

// execHelperJSON runs a webops-nethelper subcommand with a JSON config passed strictly over stdin.
// Returns (stdout, usedHelper, err). If the Go helper is unavailable for this host, usedHelper is false.
func (m *Manager) execHelperJSON(ctx context.Context, host *model.Host, subcmd string, cfg any) (string, bool, error) {
	return m.execHelperJSONWithSudo(ctx, host, subcmd, cfg, false)
}

// ExecHelperJSONWithSudo runs an embedded webops-nethelper subcommand with a JSON config passed
// strictly over stdin (optionally elevated via SUDO_ASKPASS), exported for sibling packages such as firewall.
func (m *Manager) ExecHelperJSONWithSudo(ctx context.Context, host *model.Host, subcmd string, cfg any, useSudo bool) (string, bool, error) {
	return m.execHelperJSONWithSudo(ctx, host, subcmd, cfg, useSudo)
}

func (m *Manager) execHelperJSONWithSudo(ctx context.Context, host *model.Host, subcmd string, cfg any, useSudo bool) (string, bool, error) {
	helperPath, _, err := m.EnsureRemoteHelper(ctx, host)
	if err != nil {
		return "", false, nil
	}
	var payloadStr string
	if cfg != nil {
		payload, err := json.Marshal(cfg)
		if err != nil {
			return "", false, err
		}
		payloadStr = string(payload)
	}

	run := func(p string) (string, string, int, error) {
		cmd := fmt.Sprintf("%s %s", shellQuote(p), subcmd)
		if useSudo {
			wrapped, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, cmd, payloadStr, true, "")
			return m.sshMgr.ExecOutputWithStdin(ctx, host, wrapped, wrappedStdin)
		}
		return m.sshMgr.ExecOutputWithStdin(ctx, host, cmd, payloadStr)
	}

	stdout, stderr, exitCode, runErr := run(helperPath)
	// If cached binary was deleted externally (e.g. tmpwatch), redeploy once and retry
	if exitCode == 126 || exitCode == 127 {
		m.invalidateHelperCache(host.ID)
		if newPath, _, rerr := m.EnsureRemoteHelper(ctx, host); rerr == nil {
			stdout, stderr, exitCode, runErr = run(newPath)
		}
	}
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return "", true, fmt.Errorf("go_helper %s failed (exit %d): %v (%s)", subcmd, exitCode, runErr, strings.TrimSpace(stderr))
	}
	return stdout, true, nil
}
