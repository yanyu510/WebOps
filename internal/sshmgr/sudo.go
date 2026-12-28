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
			pw = strings.ReplaceAll(strings.ReplaceAll(dec, "\r", ""), "\n", "")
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
    case "$__a" in -S|--stdin|-A|--askpass|-n|--non-interactive) command sudo "$@"; return $?;; esac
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

// PrepareSudoCommandWithStdin wraps a shell command with optional sudo escalation and/or OS user switching
// (e.g. `sudo -H -u postgres sh -c ...`) while preserving any existing stdin payload for the inner command.
// When SUDO_ASKPASS is needed for a non-root host with a stored SSH password, the password is prepended as
// line 1 of stdin and consumed by `IFS= read -r` before the inner command reads the remaining stdin.
func (m *Manager) PrepareSudoCommandWithStdin(host *model.Host, command string, stdinData string, useSudo bool, runAsUser string) (wrappedCmd string, wrappedStdin string) {
	runAsUser = strings.TrimSpace(runAsUser)
	if !useSudo && runAsUser == "" {
		return command, stdinData
	}

	sshUser := ""
	if host != nil {
		sshUser = strings.TrimSpace(host.Username)
	}

	// Already running as the desired user
	if runAsUser != "" && sshUser != "" && sshUser == runAsUser {
		return command, stdinData
	}
	if runAsUser == "" && sshUser == "root" {
		return command, stdinData
	}

	var pw string
	if host != nil && host.PasswordEnc != "" && sshUser != "root" {
		if dec, err := m.vault.Decrypt(host.PasswordEnc); err == nil {
			pw = strings.ReplaceAll(strings.ReplaceAll(dec, "\r", ""), "\n", "")
		}
	}

	quotedCmd := shellQuote(command)

	if runAsUser != "" {
		quotedUser := shellQuote(runAsUser)
		rootSwitch := "if command -v sudo >/dev/null 2>&1; then\n    sudo -H -u " + quotedUser + " sh -c " + quotedCmd + "\n  elif command -v su >/dev/null 2>&1; then\n    su -s /bin/sh " + quotedUser + " -c " + quotedCmd + "\n  else\n    echo 'cannot switch user: neither sudo nor su found' >&2; exit 127\n  fi"
		if pw == "" {
			body := "if [ \"$(id -un)\" = " + quotedUser + " ]; then\n  sh -c " + quotedCmd + "\nelif [ \"$(id -u)\" -eq 0 ]; then\n  " + rootSwitch + "\nelse\n  sudo -n -H -u " + quotedUser + " sh -c " + quotedCmd + "\nfi\n"
			return body, stdinData
		}
		preamble := `__webops_sd=$(umask 077 && mktemp -d /tmp/.webops-sudo.XXXXXX)
trap 'rm -rf "$__webops_sd"' EXIT INT TERM
IFS= read -r __webops_pw
printf '%s\n' "$__webops_pw" > "$__webops_sd/pw"
unset __webops_pw
printf '#!/bin/sh\ncat "%s/pw"\n' "$__webops_sd" > "$__webops_sd/ap"
chmod 700 "$__webops_sd/ap"
export SUDO_ASKPASS="$__webops_sd/ap"
`
		body := "if [ \"$(id -un)\" = " + quotedUser + " ]; then\n  sh -c " + quotedCmd + "\nelif [ \"$(id -u)\" -eq 0 ]; then\n  " + rootSwitch + "\nelse\n  command sudo -A -H -u " + quotedUser + " sh -c " + quotedCmd + "\nfi\n"
		return preamble + body, pw + "\n" + stdinData
	}

	// Root escalation via sudo (useSudo == true, runAsUser == "")
	if pw == "" {
		body := "if [ \"$(id -u)\" -eq 0 ]; then\n  sh -c " + quotedCmd + "\nelse\n  sudo -n sh -c " + quotedCmd + "\nfi\n"
		return body, stdinData
	}
	preamble := `__webops_sd=$(umask 077 && mktemp -d /tmp/.webops-sudo.XXXXXX)
trap 'rm -rf "$__webops_sd"' EXIT INT TERM
IFS= read -r __webops_pw
printf '%s\n' "$__webops_pw" > "$__webops_sd/pw"
unset __webops_pw
printf '#!/bin/sh\ncat "%s/pw"\n' "$__webops_sd" > "$__webops_sd/ap"
chmod 700 "$__webops_sd/ap"
export SUDO_ASKPASS="$__webops_sd/ap"
`
	body := "if [ \"$(id -u)\" -eq 0 ]; then\n  sh -c " + quotedCmd + "\nelse\n  command sudo -A sh -c " + quotedCmd + "\nfi\n"
	return preamble + body, pw + "\n" + stdinData
}
