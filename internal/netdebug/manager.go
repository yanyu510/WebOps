package netdebug

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"webops/internal/db"
	"webops/internal/netdebug/helperbin"
	"webops/internal/sshmgr"
)

var (
	safeIfaceRe     = regexp.MustCompile(`^[a-zA-Z0-9._:@-]{1,64}$`)
	safeContainerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	safeHostRe      = regexp.MustCompile(`^[a-zA-Z0-9._:\[\]-]{1,255}$`)
	safeDomainRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)
	// Strict BPF allowlist: letters, digits, spaces, IP/CIDR/port/mask chars, parens, comparison ops.
	// Blocks shell metacharacters: ; ` $ | & > < \n \r \x00 ' " \
	safeBPFRe = regexp.MustCompile(`^[a-zA-Z0-9\s.:/(),\[\]=!<>+\-*_]{0,512}$`)
)

// Manager orchestrates agentless network debugging: live & offline PCAP analysis,
// tool readiness/installation, socket/port inspection, protocol testing, path/kernel/bandwidth diagnostics.
type Manager struct {
	store      *db.Store
	sshMgr     *sshmgr.Manager
	captureDir string

	mu            sync.RWMutex
	activeCaps    map[string]*liveCapture
	echoListeners map[string]*echoControl
	protoServers  map[string]*protoServerControl

	helperMu    sync.Mutex
	helperCache map[string]cachedRemoteHelper
}

func NewManager(store *db.Store, sshMgr *sshmgr.Manager, dataDir string) *Manager {
	capDir := filepath.Join(dataDir, "netdebug", "captures")
	_ = os.MkdirAll(capDir, 0o700)
	helperbin.SetExtraDir(filepath.Join(dataDir, "helpers"))
	return &Manager{
		store:         store,
		sshMgr:        sshMgr,
		captureDir:    capDir,
		activeCaps:    make(map[string]*liveCapture),
		echoListeners: make(map[string]*echoControl),
		protoServers:  make(map[string]*protoServerControl),
		helperCache:   make(map[string]cachedRemoteHelper),
	}
}

func (m *Manager) CaptureDir() string {
	return m.captureDir
}

func (m *Manager) Close() {
	m.mu.Lock()
	caps := make([]*liveCapture, 0, len(m.activeCaps))
	for _, c := range m.activeCaps {
		caps = append(caps, c)
	}
	echos := make([]*echoControl, 0, len(m.echoListeners))
	for _, e := range m.echoListeners {
		echos = append(echos, e)
	}
	pSrvs := make([]*protoServerControl, 0, len(m.protoServers))
	for _, ps := range m.protoServers {
		pSrvs = append(pSrvs, ps)
	}
	m.mu.Unlock()
	for _, c := range caps {
		c.Stop()
	}
	for _, e := range echos {
		e.Stop()
	}
	for _, ps := range pSrvs {
		ps.Stop()
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func ValidateInterface(iface string) (string, error) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return "any", nil
	}
	if !safeIfaceRe.MatchString(iface) || strings.HasPrefix(iface, "-") {
		return "", fmt.Errorf("invalid network interface: %q", iface)
	}
	return iface, nil
}

func ValidateContainerName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if !safeContainerRe.MatchString(name) {
		return fmt.Errorf("invalid container name: %q", name)
	}
	return nil
}

func ValidateBPF(bpf string) (string, error) {
	bpf = strings.TrimSpace(bpf)
	if bpf == "" {
		return "", nil
	}
	if strings.ContainsAny(bpf, ";`$|\n\r\x00'\"\\&") {
		return "", fmt.Errorf("BPF filter contains disallowed characters")
	}
	if !safeBPFRe.MatchString(bpf) {
		return "", fmt.Errorf("BPF filter contains unsupported characters")
	}
	return bpf, nil
}

func ValidateTargetHost(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("invalid target host")
	}
	if !safeHostRe.MatchString(target) {
		return "", fmt.Errorf("invalid target host: %q", target)
	}
	return target, nil
}

func ValidateDomain(domain string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || strings.HasPrefix(domain, "-") || !safeDomainRe.MatchString(domain) {
		return "", fmt.Errorf("invalid domain name: %q", domain)
	}
	return domain, nil
}

func ValidateIPOrHost(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if net.ParseIP(v) != nil {
		return nil
	}
	_, err := ValidateTargetHost(v)
	return err
}

// ParsePortList parses "22,80,443,8000-8010" into deduplicated sorted ports (capped at maxPorts).
func ParsePortList(spec string, maxPorts int) ([]int, error) {
	if maxPorts <= 0 {
		maxPorts = 256
	}
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("ports specification is required")
	}
	seen := make(map[int]bool)
	var out []int
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.SplitN(token, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range: %q", token)
			}
			for p := lo; p <= hi; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
					if len(out) > maxPorts {
						return nil, fmt.Errorf("too many ports requested (max %d)", maxPorts)
					}
				}
			}
		} else {
			p, err := strconv.Atoi(token)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port: %q", token)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
				if len(out) > maxPorts {
					return nil, fmt.Errorf("too many ports requested (max %d)", maxPorts)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports specified")
	}
	return out, nil
}
