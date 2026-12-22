package middleware

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

// Manager orchestrates agentless SSH-CLI operations for Databases, Redis, and Kafka.
type Manager struct {
	store            *db.Store
	vault            *crypto.Vault
	sshMgr           *sshmgr.Manager
	sqliteCLIMissing sync.Map // cache of remote targets lacking sqlite3 CLI
}

func NewManager(store *db.Store, vault *crypto.Vault, sshMgr *sshmgr.Manager) *Manager {
	return &Manager{
		store:  store,
		vault:  vault,
		sshMgr: sshMgr,
	}
}

type RunResult struct {
	Stdout     string
	Stderr     string
	ExitCode   int
	DurationMs int64
}

type StreamHandle struct {
	Stdout io.ReadCloser
	Stderr *bytes.Buffer
	Wait   func() error
	Close  func()
}

// resolveHost loads the target managed host for non-local connections.
func (m *Manager) resolveHost(conn *model.MiddlewareConnection) (*model.Host, error) {
	if conn.ExecMode == "local" {
		return nil, nil
	}
	if strings.TrimSpace(conn.HostID) == "" {
		return nil, errors.New("managed host is required for remote execution")
	}
	host, err := m.store.GetHost(conn.HostID)
	if err != nil {
		return nil, fmt.Errorf("load host: %w", err)
	}
	return host, nil
}

func (m *Manager) decryptSecret(enc string) (string, error) {
	if strings.TrimSpace(enc) == "" {
		return "", nil
	}
	return m.vault.Decrypt(enc)
}

// wrapForExecMode adapts a POSIX sh script for host, docker exec, podman exec, or local execution.
// For docker/podman, opts.RunAsUser is passed via `-u` so the command runs as that container user.
func wrapForExecMode(conn *model.MiddlewareConnection, opts ConnOptions, innerScript string) (string, error) {
	runAs := strings.TrimSpace(opts.RunAsUser)
	if err := ValidateRunAsUser(conn.ExecMode, runAs); err != nil {
		return "", err
	}
	switch conn.ExecMode {
	case "", "host", "local":
		return innerScript, nil
	case "docker", "podman":
		if err := ValidateContainerName(conn.ContainerName); err != nil {
			return "", err
		}
		runtimeBin := conn.ExecMode
		if runAs != "" {
			return fmt.Sprintf("%s exec -i -u %s %s sh -c %s", runtimeBin, ShellQuote(runAs), ShellQuote(conn.ContainerName), ShellQuote(innerScript)), nil
		}
		return fmt.Sprintf("%s exec -i %s sh -c %s", runtimeBin, ShellQuote(conn.ContainerName), ShellQuote(innerScript)), nil
	default:
		return "", fmt.Errorf("unsupported execution mode: %s", conn.ExecMode)
	}
}

// resolveHostEscalation determines host-level sudo/user switching flags for a connection.
// In docker/podman mode, RunAsUser is handled inside `docker/podman exec -u`, while UseSudo elevates the host runtime CLI.
func resolveHostEscalation(conn *model.MiddlewareConnection, opts ConnOptions) (hostUseSudo bool, hostRunAsUser string) {
	if conn.ExecMode == "docker" || conn.ExecMode == "podman" {
		return opts.UseSudo, ""
	}
	hostRunAsUser = strings.TrimSpace(opts.RunAsUser)
	hostUseSudo = opts.UseSudo || hostRunAsUser != ""
	return hostUseSudo, hostRunAsUser
}

// wrapLocalEscalation wraps a local command with non-interactive sudo/su when requested in local mode.
func wrapLocalEscalation(cmdStr string, useSudo bool, runAsUser string) string {
	runAsUser = strings.TrimSpace(runAsUser)
	if !useSudo && runAsUser == "" {
		return cmdStr
	}
	quotedCmd := ShellQuote(cmdStr)
	if runAsUser != "" {
		quotedUser := ShellQuote(runAsUser)
		return fmt.Sprintf(`if [ "$(id -un)" = %s ]; then
  sh -c %s
elif [ "$(id -u)" -eq 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    sudo -H -u %s sh -c %s
  else
    su -s /bin/sh %s -c %s
  fi
else
  sudo -n -H -u %s sh -c %s
fi`, quotedUser, quotedCmd, quotedUser, quotedCmd, quotedUser, quotedCmd, quotedUser, quotedCmd)
	}
	return fmt.Sprintf(`if [ "$(id -u)" -eq 0 ]; then
  sh -c %s
else
  sudo -n sh -c %s
fi`, quotedCmd, quotedCmd)
}

// mkTempDirPreamble returns a portable POSIX snippet creating a 0700 temp directory in $__d with automatic cleanup.
const mkTempDirPreamble = `
__d=$(umask 077 && (mktemp -d /tmp/.webops-mw.XXXXXX 2>/dev/null || { _td="/tmp/.webops-mw.$$.$(date +%s 2>/dev/null || echo 1)"; mkdir -p "$_td" && chmod 700 "$_td" && printf '%s' "$_td"; }))
trap 'rm -rf "$__d"' EXIT INT TERM
`

// Exec runs an inner POSIX script on the connection's target (host / docker / podman / local) with optional stdin.
func (m *Manager) Exec(ctx context.Context, conn *model.MiddlewareConnection, innerScript string, stdinData string, timeout time.Duration) (*RunResult, error) {
	opts := ParseConnOptions(conn.OptionsJSON)
	if timeout <= 0 {
		timeout = time.Duration(opts.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmdStr, err := wrapForExecMode(conn, opts, innerScript)
	if err != nil {
		return nil, err
	}
	hostUseSudo, hostRunAsUser := resolveHostEscalation(conn, opts)

	start := time.Now()
	if conn.ExecMode == "local" {
		cmdStr = wrapLocalEscalation(cmdStr, hostUseSudo, hostRunAsUser)
		cmd := exec.CommandContext(runCtx, "sh", "-c", cmdStr)
		if stdinData != "" {
			cmd.Stdin = strings.NewReader(stdinData)
		}
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		dur := time.Since(start).Milliseconds()
		exitCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}
		return &RunResult{
			Stdout:     outBuf.String(),
			Stderr:     errBuf.String(),
			ExitCode:   exitCode,
			DurationMs: dur,
		}, runErr
	}

	host, err := m.resolveHost(conn)
	if err != nil {
		return nil, err
	}
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, cmdStr, stdinData, hostUseSudo, hostRunAsUser)
	stdout, stderr, exitCode, runErr := m.sshMgr.ExecOutputWithStdin(runCtx, host, wrappedCmd, wrappedStdin)
	return &RunResult{
		Stdout:     stdout,
		Stderr:     stderr,
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
	}, runErr
}

// ExecWithStdinReader runs an inner POSIX script streaming an arbitrary binary io.Reader to stdin
// (used for zero-copy remote SQLite file write-back over host/docker/podman + optional sudo/runAsUser).
func (m *Manager) ExecWithStdinReader(ctx context.Context, conn *model.MiddlewareConnection, innerScript string, stdinReader io.Reader, timeout time.Duration) (*RunResult, error) {
	opts := ParseConnOptions(conn.OptionsJSON)
	if timeout <= 0 {
		timeout = time.Duration(opts.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmdStr, err := wrapForExecMode(conn, opts, innerScript)
	if err != nil {
		return nil, err
	}
	hostUseSudo, hostRunAsUser := resolveHostEscalation(conn, opts)

	start := time.Now()
	if conn.ExecMode == "local" {
		cmdStr = wrapLocalEscalation(cmdStr, hostUseSudo, hostRunAsUser)
		cmd := exec.CommandContext(runCtx, "sh", "-c", cmdStr)
		cmd.Stdin = stdinReader
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		exitCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}
		return &RunResult{
			Stdout:     outBuf.String(),
			Stderr:     errBuf.String(),
			ExitCode:   exitCode,
			DurationMs: time.Since(start).Milliseconds(),
		}, runErr
	}

	host, err := m.resolveHost(conn)
	if err != nil {
		return nil, err
	}
	wrappedCmd, sudoPrefix := m.sshMgr.PrepareSudoCommandWithStdin(host, cmdStr, "", hostUseSudo, hostRunAsUser)
	client, err := m.sshMgr.GetClient(runCtx, host)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		m.sshMgr.Invalidate(host.ID)
		client, err = m.sshMgr.GetClient(runCtx, host)
		if err != nil {
			return nil, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return nil, err
		}
	}
	defer sess.Close()

	if sudoPrefix != "" {
		if stdinReader != nil {
			sess.Stdin = io.MultiReader(strings.NewReader(sudoPrefix), stdinReader)
		} else {
			sess.Stdin = strings.NewReader(sudoPrefix)
		}
	} else {
		sess.Stdin = stdinReader
	}
	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(wrappedCmd)
	}()
	var runErr error
	select {
	case <-runCtx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		runErr = runCtx.Err()
	case runErr = <-done:
	}

	exitCode := 0
	if runErr != nil {
		var ee *ssh.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitStatus()
		} else {
			exitCode = -1
		}
	}
	return &RunResult{
		Stdout:     outBuf.String(),
		Stderr:     errBuf.String(),
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
	}, runErr
}

// StartStream starts a long-running or streaming CLI command (used for streaming SQL exports and Kafka Live Tail).
func (m *Manager) StartStream(ctx context.Context, conn *model.MiddlewareConnection, innerScript string, stdinData string) (*StreamHandle, error) {
	opts := ParseConnOptions(conn.OptionsJSON)
	cmdStr, err := wrapForExecMode(conn, opts, innerScript)
	if err != nil {
		return nil, err
	}
	hostUseSudo, hostRunAsUser := resolveHostEscalation(conn, opts)

	if conn.ExecMode == "local" {
		cmdStr = wrapLocalEscalation(cmdStr, hostUseSudo, hostRunAsUser)
		cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
		if stdinData != "" {
			cmd.Stdin = strings.NewReader(stdinData)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		var once sync.Once
		return &StreamHandle{
			Stdout: stdoutPipe,
			Stderr: &errBuf,
			Wait:   cmd.Wait,
			Close: func() {
				once.Do(func() {
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
				})
			},
		}, nil
	}

	host, err := m.resolveHost(conn)
	if err != nil {
		return nil, err
	}
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, cmdStr, stdinData, hostUseSudo, hostRunAsUser)
	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		m.sshMgr.Invalidate(host.ID)
		client, err = m.sshMgr.GetClient(ctx, host)
		if err != nil {
			return nil, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return nil, err
		}
	}

	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdoutR, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf

	if err := sess.Start(wrappedCmd); err != nil {
		_ = sess.Close()
		return nil, err
	}

	pr, pw := io.Pipe()
	go func() {
		_, copyErr := io.Copy(pw, stdoutR)
		_ = pw.CloseWithError(copyErr)
	}()

	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
			_ = pw.Close()
		})
	}

	go func() {
		<-ctx.Done()
		closeFn()
	}()

	return &StreamHandle{
		Stdout: pr,
		Stderr: &errBuf,
		Wait:   sess.Wait,
		Close:  closeFn,
	}, nil
}

// TestConnection verifies connectivity and returns engine version and latency.
func (m *Manager) TestConnection(ctx context.Context, conn *model.MiddlewareConnection) *model.MWTestResult {
	switch conn.Category {
	case "database":
		return m.TestSQLConnection(ctx, conn)
	case "redis":
		return m.TestRedisConnection(ctx, conn)
	case "kafka":
		return m.TestKafkaConnection(ctx, conn)
	default:
		return &model.MWTestResult{Success: false, Error: "unsupported middleware category: " + conn.Category}
	}
}

// PrepareInteractiveCLI creates a short-lived, auto-cleaning 0700 launcher script on the managed host
// so ServeTerminalCommand can drop the user straight into mysql / psql / sqlite3 / clickhouse-client / redis-cli / kafka shell
// without ever sending plaintext passwords to the browser or shell history.
func (m *Manager) PrepareInteractiveCLI(ctx context.Context, conn *model.MiddlewareConnection) (host *model.Host, startCmd string, banner string, cleanup func(), err error) {
	if conn.ExecMode == "local" {
		return nil, "", "", nil, errors.New("interactive Web terminal requires a managed SSH host")
	}
	if conn.ReadOnly {
		return nil, "", "", nil, errors.New("interactive CLI is disabled for read-only connections")
	}
	if err := ValidateCLIPathForEngine(conn.Engine, conn.CLIPath); err != nil {
		return nil, "", "", nil, err
	}
	if err := ValidateHostSpec(conn.TargetHost); err != nil {
		return nil, "", "", nil, err
	}
	if err := ValidateSingleLineField("username", conn.Username, 128); err != nil {
		return nil, "", "", nil, err
	}
	if err := ValidateSingleLineField("database", conn.DatabaseName, 300); err != nil {
		return nil, "", "", nil, err
	}
	host, err = m.resolveHost(conn)
	if err != nil {
		return nil, "", "", nil, err
	}
	pw, err := m.decryptSecret(conn.PasswordEnc)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("decrypt password: %w", err)
	}
	extraSecret, err := m.decryptSecret(conn.ExtraSecretEnc)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("decrypt extra secret: %w", err)
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	if err := ValidateSingleLineField("charset", opts.Charset, 64); err != nil {
		return nil, "", "", nil, err
	}
	if err := ValidateRunAsUser(conn.ExecMode, opts.RunAsUser); err != nil {
		return nil, "", "", nil, err
	}
	extraCLIArgs, err := ParseAndValidateCLIArgs(conn.Engine, opts.CLIArgs)
	if err != nil {
		return nil, "", "", nil, err
	}

	// Build an inner launch script that runs inside the target environment (host or container).
	// For host mode, we stage credentials into a 0700 temp file on the host via stdin, then return `sh /tmp/.../run.sh`.
	// For docker/podman mode, we stage into a 0700 temp file inside the container via `docker exec -i`, then return `docker exec -it <c> sh /tmp/.../run.sh`.
	var launchBody string
	var bannerTitle string
	rawTargetHost := strings.TrimSpace(conn.TargetHost)
	targetHost := rawTargetHost
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}

	switch conn.Engine {
	case "mysql", "starrocks":
		bin := resolveCLIBin(conn.CLIPath, "mysql")
		port := conn.TargetPort
		if port <= 0 {
			if conn.Engine == "starrocks" {
				port = 9030
			} else {
				port = 3306
			}
		}
		var args []string
		args = append(args, ShellQuote(bin))
		if pw != "" {
			args = append(args, `--defaults-extra-file="$__d/my.cnf"`)
		}
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost), "-P", fmt.Sprintf("%d", port))
		} else if conn.TargetPort > 0 {
			args = append(args, "-P", fmt.Sprintf("%d", conn.TargetPort))
		}
		if conn.Username != "" {
			args = append(args, "-u", ShellQuote(conn.Username))
		}
		if opts.Charset != "" {
			args = append(args, "--default-character-set="+ShellQuote(opts.Charset))
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		if conn.DatabaseName != "" {
			args = append(args, ShellQuote(conn.DatabaseName))
		}
		launchBody = strings.Join(args, " ")
		ep := "local socket"
		if rawTargetHost != "" {
			ep = fmt.Sprintf("%s:%d", rawTargetHost, port)
		}
		bannerTitle = fmt.Sprintf("%s CLI (%s) -> %s", strings.ToUpper(conn.Engine), conn.Name, ep)

	case "postgres":
		bin := resolveCLIBin(conn.CLIPath, "psql")
		port := conn.TargetPort
		if port <= 0 {
			port = 5432
		}
		var args []string
		if pw != "" {
			args = append(args, `PGPASSFILE="$__d/pgpass"`)
		}
		args = append(args, ShellQuote(bin))
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost))
		}
		args = append(args, "-p", fmt.Sprintf("%d", port))
		if conn.Username != "" {
			args = append(args, "-U", ShellQuote(conn.Username))
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		if conn.DatabaseName != "" {
			args = append(args, "-d", ShellQuote(conn.DatabaseName))
		}
		launchBody = strings.Join(args, " ")
		ep := fmt.Sprintf("local socket:%d", port)
		if rawTargetHost != "" {
			ep = fmt.Sprintf("%s:%d", rawTargetHost, port)
		}
		bannerTitle = fmt.Sprintf("PostgreSQL CLI (%s) -> %s", conn.Name, ep)

	case "sqlite":
		bin := resolveCLIBin(conn.CLIPath, "sqlite3")
		dbPath := conn.DatabaseName
		if dbPath == "" {
			dbPath = ":memory:"
		}
		var sqliteArgs []string
		sqliteArgs = append(sqliteArgs, ShellQuote(bin))
		sqliteArgs = AppendQuotedCLIArgs(sqliteArgs, extraCLIArgs)
		sqliteArgs = append(sqliteArgs, ShellQuote(dbPath))
		launchBody = strings.Join(sqliteArgs, " ")
		bannerTitle = fmt.Sprintf("SQLite CLI (%s) -> %s", conn.Name, dbPath)

	case "clickhouse":
		bin := resolveCLIBin(conn.CLIPath, "clickhouse-client")
		port := conn.TargetPort
		if port <= 0 {
			port = 9000
		}
		var args []string
		args = append(args, ShellQuote(bin))
		if pw != "" {
			args = append(args, `--config-file="$__d/ch.xml"`)
		}
		args = append(args, "--host", ShellQuote(targetHost), "--port", fmt.Sprintf("%d", port))
		if conn.Username != "" {
			args = append(args, "--user", ShellQuote(conn.Username))
		}
		if conn.DatabaseName != "" {
			args = append(args, "--database", ShellQuote(conn.DatabaseName))
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		launchBody = strings.Join(args, " ")
		bannerTitle = fmt.Sprintf("ClickHouse CLI (%s) -> %s:%d", conn.Name, targetHost, port)

	case "redis":
		bin := resolveCLIBin(conn.CLIPath, "redis-cli")
		port := conn.TargetPort
		if port <= 0 {
			port = 6379
		}
		var args []string
		if pw != "" {
			args = append(args, `REDISCLI_AUTH="$(cat "$__d/pw")"`)
		}
		args = append(args, ShellQuote(bin), "-h", ShellQuote(targetHost), "-p", fmt.Sprintf("%d", port))
		if opts.RedisDB > 0 {
			args = append(args, "-n", fmt.Sprintf("%d", opts.RedisDB))
		}
		if opts.RedisCluster {
			args = append(args, "-c")
		}
		if opts.TLS {
			args = append(args, "--tls")
		}
		if conn.Username != "" {
			args = append(args, "--user", ShellQuote(conn.Username))
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		launchBody = strings.Join(args, " ")
		bannerTitle = fmt.Sprintf("Redis CLI (%s) -> %s:%d", conn.Name, targetHost, port)

	case "kafka":
		binDir := strings.TrimRight(strings.TrimSpace(conn.CLIPath), "/")
		bootstrap := kafkaBootstrap(conn)
		var envLines []string
		if binDir != "" {
			envLines = append(envLines, fmt.Sprintf("export PATH=%s:\"$PATH\"", ShellQuote(binDir)))
		}
		envLines = append(envLines, fmt.Sprintf("export KAFKA_BOOTSTRAP=%s", ShellQuote(bootstrap)))
		if hasKafkaClientConfig(opts, pw, extraSecret) {
			envLines = append(envLines, `export KAFKA_CONFIG="$__d/client.properties"`)
		}
		envLines = append(envLines, `printf '\033[36m[Kafka CLI Ready]\033[0m Bootstrap: %s\n' "$KAFKA_BOOTSTRAP"`)
		if hasKafkaClientConfig(opts, pw, extraSecret) {
			envLines = append(envLines, `printf 'Config file: %s (auto-cleaned on exit)\n\n' "$KAFKA_CONFIG"`)
		}
		envLines = append(envLines, `if command -v bash >/dev/null 2>&1; then bash -i; else sh -i; fi`)
		launchBody = strings.Join(envLines, "\n")
		bannerTitle = fmt.Sprintf("Kafka CLI (%s) -> %s", conn.Name, bootstrap)

	default:
		return nil, "", "", nil, fmt.Errorf("unsupported engine for interactive CLI: %s", conn.Engine)
	}

	// Stage the 0700 temp dir + credential files + run.sh on the target (host or container) via stdin.
	var stageBuilder strings.Builder
	stageBuilder.WriteString(`__d=$(umask 077 && (mktemp -d /tmp/.webops-cli.XXXXXX 2>/dev/null || { _td="/tmp/.webops-cli.$$.$(date +%s 2>/dev/null || echo 1)"; mkdir -p "$_td" && chmod 700 "$_td" && printf '%s' "$_td"; }))` + "\n")
	stageBuilder.WriteString("IFS= read -r __pw\n")

	cleanPw := strings.ReplaceAll(strings.ReplaceAll(pw, "\r", ""), "\n", "")
	var stdinBuf strings.Builder
	stdinBuf.WriteString(cleanPw + "\n")

	switch conn.Engine {
	case "mysql", "starrocks":
		if pw != "" {
			stdinBuf.Reset()
			stdinBuf.WriteString(escapeMySQLCnfValue(cleanPw) + "\n")
			stageBuilder.WriteString(`printf '[client]\npassword="%s"\n' "$__pw" > "$__d/my.cnf" && chmod 600 "$__d/my.cnf"` + "\n")
		}
	case "postgres":
		if pw != "" {
			port := conn.TargetPort
			if port <= 0 {
				port = 5432
			}
			user := conn.Username
			if user == "" {
				user = "*"
			} else {
				user = escapePGPassField(user)
			}
			escapedPw := escapePGPassField(cleanPw)
			stdinBuf.Reset()
			stdinBuf.WriteString(escapedPw + "\n")
			pgpassHost := "*"
			if rawTargetHost != "" {
				pgpassHost = escapePGPassField(rawTargetHost)
			}
			stageBuilder.WriteString(fmt.Sprintf(`printf '%%s:%%s:*:%%s:%%s\n' %s %s %s "$__pw" > "$__d/pgpass" && chmod 600 "$__d/pgpass"`+"\n",
				ShellQuote(pgpassHost), ShellQuote(fmt.Sprintf("%d", port)), ShellQuote(user)))
		}
	case "clickhouse":
		if pw != "" {
			xmlPw := xmlEscape(cleanPw)
			stdinBuf.Reset()
			stdinBuf.WriteString(xmlPw + "\n")
			stageBuilder.WriteString(`printf '<config><password>%s</password></config>\n' "$__pw" > "$__d/ch.xml" && chmod 600 "$__d/ch.xml"` + "\n")
		}
	case "redis":
		if pw != "" {
			stageBuilder.WriteString(`printf '%s' "$__pw" > "$__d/pw" && chmod 600 "$__d/pw"` + "\n")
		}
	case "kafka":
		if hasKafkaClientConfig(opts, pw, extraSecret) {
			props := buildKafkaPropertiesContent(conn, opts, pw, extraSecret)
			stdinBuf.WriteString(props)
			stageBuilder.WriteString(`cat > "$__d/client.properties" && chmod 600 "$__d/client.properties"` + "\n")
		}
	}

	// Self-cleaning launcher: marks started flag so watchdog won't remove active session dir, then removes on EXIT/INT/TERM/HUP
	runScript := fmt.Sprintf("#!/bin/sh\n__d=%s\n: > \"$__d/.started\"\ntrap 'rm -rf \"$__d\"' EXIT INT TERM HUP\n%s\n", `"$(dirname "$0")"`, launchBody)
	stageBuilder.WriteString("cat > \"$__d/run.sh\" <<'__WEBOPS_CLI_EOF__'\n")
	stageBuilder.WriteString(runScript)
	stageBuilder.WriteString("__WEBOPS_CLI_EOF__\n")
	stageBuilder.WriteString("chmod 700 \"$__d/run.sh\"\n")
	// Orphaned temp-dir safety watchdog: if run.sh is not launched within 30s, wipe $__d automatically
	stageBuilder.WriteString("(sleep 30; [ ! -f \"$__d/.started\" ] && rm -rf \"$__d\") >/dev/null 2>&1 &\n")
	stageBuilder.WriteString("printf '%s' \"$__d/run.sh\"\n")

	res, err := m.Exec(ctx, conn, stageBuilder.String(), stdinBuf.String(), 15*time.Second)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("prepare interactive CLI: %v (%s)", err, strings.TrimSpace(res.Stderr))
	}
	remoteRunScript := strings.TrimSpace(res.Stdout)
	if remoteRunScript == "" || !strings.HasPrefix(remoteRunScript, "/tmp/.webops-cli.") || strings.Contains(remoteRunScript, "..") {
		return nil, "", "", nil, fmt.Errorf("unexpected launcher path: %q", remoteRunScript)
	}
	remoteDir := remoteRunScript[:strings.LastIndex(remoteRunScript, "/")]
	cleanup = func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = m.Exec(cctx, conn, "rm -rf "+ShellQuote(remoteDir), "", 5*time.Second)
	}

	runAs := strings.TrimSpace(opts.RunAsUser)
	sshUser := strings.TrimSpace(host.Username)
	if conn.ExecMode == "docker" || conn.ExecMode == "podman" {
		if err := ValidateContainerName(conn.ContainerName); err != nil {
			cleanup()
			return nil, "", "", nil, err
		}
		if runAs != "" {
			startCmd = fmt.Sprintf("%s exec -it -u %s %s sh %s", conn.ExecMode, ShellQuote(runAs), ShellQuote(conn.ContainerName), ShellQuote(remoteRunScript))
		} else {
			startCmd = fmt.Sprintf("%s exec -it %s sh %s", conn.ExecMode, ShellQuote(conn.ContainerName), ShellQuote(remoteRunScript))
		}
		if opts.UseSudo && sshUser != "root" {
			startCmd = "sudo " + startCmd
		}
	} else {
		if runAs != "" && runAs != sshUser {
			if sshUser == "root" {
				startCmd = fmt.Sprintf("if command -v sudo >/dev/null 2>&1; then sudo -H -u %s sh %s; else su -s /bin/sh %s -c %s; fi",
					ShellQuote(runAs), ShellQuote(remoteRunScript), ShellQuote(runAs), ShellQuote("sh "+ShellQuote(remoteRunScript)))
			} else {
				startCmd = fmt.Sprintf("sudo -H -u %s sh %s", ShellQuote(runAs), ShellQuote(remoteRunScript))
			}
		} else if opts.UseSudo && sshUser != "root" {
			startCmd = fmt.Sprintf("sudo sh %s", ShellQuote(remoteRunScript))
		} else {
			startCmd = fmt.Sprintf("sh %s", ShellQuote(remoteRunScript))
		}
	}
	return host, startCmd, bannerTitle, cleanup, nil
}

func resolveCLIBin(customPath, defaultBin string) string {
	p := strings.TrimSpace(customPath)
	if p == "" {
		return defaultBin
	}
	return p
}

func escapeMySQLCnfValue(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}

func escapePGPassField(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `:`, `\:`)
	return r.Replace(s)
}

func escapeJAASString(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `;`, `\;`)
	return r.Replace(s)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
