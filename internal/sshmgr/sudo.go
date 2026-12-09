package sshmgr

import (
	"context"
	"strings"

	"webops/internal/model"
)

// prepareSudoCommand wraps a shell command so that:
//  1. When useSudo is true, the entire command runs with root privileges via sudo (when non-root).
//  2. When the host has a stored SSH password and is non-root, a temporary 0700 SUDO_ASKPASS
//     helper is created on the fly with the password delivered solely via SSH stdin (never in
//     command-line arguments or task logs) and cleaned up automatically on exit.
//  3. Even when useSudo is false, if the command itself calls `sudo` on a non-root host with
//     a stored SSH password, SUDO_ASKPASS + a `sudo()` wrapper are injected automatically so
//     inline `sudo ...` commands work without requiring a TTY.
func (m *Manager) prepareSudoCommand(host *model.Host, command string, useSudo bool) (wrappedCmd string, stdinPayload string) {
	if host == nil {
		return command, ""
	}
	if strings.TrimSpace(host.Username) == "root" {
		return command, ""
	}
	hasSudoInCmd := strings.Contains(command, "sudo")
	if !useSudo && !hasSudoInCmd {
		return command, ""
	}

	var pw string
	if host.PasswordEnc != "" {
		if dec, err := m.vault.Decrypt(host.PasswordEnc); err == nil {
			pw = strings.TrimRight(dec, "\r\n")
		}
	}

	// No stored password: if useSudo is explicitly requested, attempt NOPASSWD sudo (-n)
	if pw == "" {
		if useSudo {
			return "if [ \"$(id -u)\" -eq 0 ]; then\n" + command + "\nelse\n  sudo -n sh -c " + shellQuote(command) + "\nfi", ""
		}
		return command, ""
	}

	// Stored SSH password available: pass via stdin into a 0700 askpass helper
	preamble := `__webops_sd=$(umask 077 && mktemp -d /tmp/.webops-sudo.XXXXXX)
trap 'rm -rf "$__webops_sd"' EXIT INT TERM
IFS= read -r __webops_pw
printf '%s\n' "$__webops_pw" > "$__webops_sd/pw"
unset __webops_pw
printf '#!/bin/sh\ncat "%s/pw"\n' "$__webops_sd" > "$__webops_sd/ap"
chmod 700 "$__webops_sd/ap"
export SUDO_ASKPASS="$__webops_sd/ap"
sudo() {
  for __a in "$@"; do
    case "$__a" in -S|--stdin|-A|--askpass) command sudo "$@"; return $?;; esac
  done
  command sudo -A "$@"
}
`
	if useSudo {
		body := "if [ \"$(id -u)\" -eq 0 ]; then\n" + command + "\nelse\n  command sudo -A sh -c " + shellQuote(command) + "\nfi\n"
		return preamble + body, pw + "\n"
	}
	return preamble + command + "\n", pw + "\n"
}

// ExecOutputWithSudo runs a command with optional root escalation and automatic sudo password injection.
func (m *Manager) ExecOutputWithSudo(ctx context.Context, host *model.Host, cmd string, useSudo bool) (stdout string, stderr string, exitCode int, err error) {
	wrapped, stdinData := m.prepareSudoCommand(host, cmd, useSudo)
	return m.execOutputWithStdin(ctx, host, wrapped, stdinData)
}
