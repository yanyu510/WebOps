package docker

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
)

var (
	dockerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	execUserRe   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}(:[a-zA-Z0-9_.-]{1,64})?$`)
	sinceValRe   = regexp.MustCompile(`^[0-9]{1,8}[smhd]$|^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.Z+-]+$`)
)

func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func ValidateContainerRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("container id or name is required")
	}
	if !dockerNameRe.MatchString(ref) {
		return fmt.Errorf("invalid container reference: %q", ref)
	}
	return nil
}

func ValidateNetworkRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("network id or name is required")
	}
	if !dockerNameRe.MatchString(ref) {
		return fmt.Errorf("invalid network reference: %q", ref)
	}
	return nil
}

func ValidateNetworkDriver(driver string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(driver))
	if d == "" {
		return "bridge", nil
	}
	switch d {
	case "bridge", "overlay", "macvlan", "ipvlan", "host", "none":
		return d, nil
	default:
		return "", fmt.Errorf("unsupported network driver: %q", driver)
	}
}

func ValidateCIDR(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if _, _, err := net.ParseCIDR(s); err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	return nil
}

func ValidateIP(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("invalid IP address: %q", s)
	}
	return nil
}

func ValidateContainerPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/", nil
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", fmt.Errorf("path contains illegal control characters")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

func ValidateRemovableContainerPath(p string) (string, error) {
	cleaned, err := ValidateContainerPath(p)
	if err != nil {
		return "", err
	}
	protected := map[string]bool{
		"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
		"/lib": true, "/lib64": true, "/proc": true, "/root": true,
		"/sbin": true, "/sys": true, "/usr": true, "/var": true,
	}
	if protected[cleaned] {
		return "", fmt.Errorf("refusing to delete protected container path: %s", cleaned)
	}
	return cleaned, nil
}

func ValidateExecShell(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "auto" {
		return "auto", nil
	}
	allowed := map[string]bool{
		"/bin/bash": true, "/bin/sh": true, "/bin/ash": true, "/bin/zsh": true,
		"/usr/bin/bash": true, "/usr/bin/zsh": true,
		"bash": true, "sh": true, "ash": true, "zsh": true,
	}
	if !allowed[s] {
		return "", fmt.Errorf("unsupported shell: %q", s)
	}
	return s, nil
}

func ValidateExecUser(u string) error {
	u = strings.TrimSpace(u)
	if u == "" {
		return nil
	}
	if !execUserRe.MatchString(u) {
		return fmt.Errorf("invalid container user: %q", u)
	}
	return nil
}

func ValidateLogSince(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if !sinceValRe.MatchString(s) {
		return fmt.Errorf("invalid since parameter: %q", s)
	}
	return nil
}

func IsSensitiveEnvKey(key string) bool {
	u := strings.ToUpper(key)
	for _, kw := range []string{"PASS", "SECRET", "TOKEN", "KEY", "PWD", "CREDENTIAL", "AUTH", "PRIVATE", "CERT"} {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return false
}
