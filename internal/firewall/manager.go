package firewall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"webops/internal/db"
	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

var (
	safeIdentRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	safePortSpecRe = regexp.MustCompile(`^\d{1,5}([-:]\d{1,5})?$`)
	safeCommentRe  = regexp.MustCompile(`^[a-zA-Z0-9 _.:/@,-]{1,120}$`)
	safeRichRuleRe = regexp.MustCompile(`^rule\s+[a-zA-Z0-9\s=".:/_,-]{4,240}$`)
)

type pendingConfirmJob struct {
	HostID           string
	Token            string
	TargetSnapshotID string // non-empty when switching to an existing snapshot (moves active pointer, no duplicate copy)
	Label            string // metadata for creating a new snapshot ONLY upon confirmation (for rule edits)
	Note             string
	Source           string
	Username         string
	RemoteDir        string
	Engine           string
	UseSudo          bool
	ExpiresAt        time.Time
}

// HelperRunner executes embedded zero-dependency webops-nethelper subcommands on managed hosts.
type HelperRunner interface {
	ExecHelperJSONWithSudo(ctx context.Context, host *model.Host, subcmd string, cfg any, useSudo bool) (string, bool, error)
}

// Manager orchestrates agentless SSH firewall inspection, visual edits,
// commit-confirm anti-lockout safety, versioning, and cluster connectivity probes.
type Manager struct {
	store        *db.Store
	sshMgr       *sshmgr.Manager
	helperRunner HelperRunner

	mu      sync.Mutex
	pending map[string]*pendingConfirmJob // hostID -> active unconfirmed change
}

func NewManager(store *db.Store, sshMgr *sshmgr.Manager) *Manager {
	return &Manager{
		store:   store,
		sshMgr:  sshMgr,
		pending: make(map[string]*pendingConfirmJob),
	}
}

// SetHelperRunner attaches the embedded nethelper runner used as a zero-dependency ctnetlink fallback.
func (m *Manager) SetHelperRunner(r HelperRunner) {
	m.helperRunner = r
}

// ApplyRequest describes a structured visual firewall mutation.
type ApplyRequest struct {
	Plane             string   `json:"plane" binding:"required"`  // firewalld, nftables, iptables, docker_user, quick_ban
	Action            string   `json:"action" binding:"required"` // see switch below
	Zone              string   `json:"zone,omitempty"`
	Family            string   `json:"family,omitempty"` // nftables family: inet, ip, ip6
	Table             string   `json:"table,omitempty"`
	Chain             string   `json:"chain,omitempty"`
	Handle            int      `json:"handle,omitempty"`   // nftables rule handle
	Position          int      `json:"position,omitempty"` // 1-based rule index for insert/delete/move
	NewPosition       int      `json:"newPosition,omitempty"`
	Protocol          string   `json:"protocol,omitempty"` // tcp, udp, icmp, all
	Port              string   `json:"port,omitempty"`     // "80", "8000-8010", "80,443"
	Service           string   `json:"service,omitempty"`  // firewalld service name
	Source            string   `json:"source,omitempty"`   // IP or CIDR
	Dest              string   `json:"dest,omitempty"`
	InIface           string   `json:"inIface,omitempty"`
	OutIface          string   `json:"outIface,omitempty"`
	Target            string   `json:"target,omitempty"` // ACCEPT, DROP, REJECT
	State             string   `json:"state,omitempty"`
	Comment           string   `json:"comment,omitempty"`
	RichRule          string   `json:"richRule,omitempty"`
	AllowedCIDRs      []string `json:"allowedCidrs,omitempty"` // for restrict_docker_port
	Permanent         bool     `json:"permanent"`
	Masquerade        bool     `json:"masquerade"`
	ConfirmTimeoutSec int      `json:"confirmTimeoutSec"` // 0 = immediate, >0 (e.g. 60) = Dead Man's Switch
	Label             string   `json:"label,omitempty"`
	Note              string   `json:"note,omitempty"`
	ForceOverride     bool     `json:"forceOverride,omitempty"`
	UseSudo           *bool    `json:"useSudo,omitempty"`
}

func resolveUseSudo(ptr *bool, fallback bool) bool {
	if ptr != nil {
		return *ptr
	}
	return fallback
}

// ApplyResult returns the updated firewall state, newly captured snapshot, and optional commit-confirm token.
type ApplyResult struct {
	State          *model.FirewallState       `json:"state"`
	Snapshot       *model.FirewallSnapshot    `json:"snapshot,omitempty"`
	PendingConfirm *model.PendingConfirmState `json:"pendingConfirm,omitempty"`
	Output         string                     `json:"output,omitempty"`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validateIdent(v, field string) error {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 || strings.HasPrefix(v, "-") || !safeIdentRe.MatchString(v) {
		return fmt.Errorf("invalid %s", field)
	}
	return nil
}

func validateCIDRorIP(v string) error {
	v = strings.TrimSpace(v)
	if v == "" || v == "0.0.0.0/0" || v == "::/0" {
		return nil
	}
	if strings.Contains(v, "/") {
		if _, _, err := net.ParseCIDR(v); err != nil {
			return fmt.Errorf("invalid CIDR: %s", v)
		}
		return nil
	}
	if net.ParseIP(v) == nil {
		return fmt.Errorf("invalid IP address: %s", v)
	}
	return nil
}

func validatePortSpec(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("port is required")
	}
	if !safePortSpecRe.MatchString(p) {
		return fmt.Errorf("invalid port specification: %s", p)
	}
	sep := ""
	if strings.Contains(p, "-") {
		sep = "-"
	} else if strings.Contains(p, ":") {
		sep = ":"
	}
	if sep != "" {
		parts := strings.SplitN(p, sep, 2)
		lo, _ := strconv.Atoi(parts[0])
		hi, _ := strconv.Atoi(parts[1])
		if lo < 1 || hi > 65535 || lo > hi {
			return fmt.Errorf("port range out of bounds: %s", p)
		}
		return nil
	}
	n, _ := strconv.Atoi(p)
	if n < 1 || n > 65535 {
		return fmt.Errorf("port out of bounds: %s", p)
	}
	return nil
}

func validateProtocol(p string, allowAll bool) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		if allowAll {
			return "all", nil
		}
		return "tcp", nil
	}
	switch p {
	case "tcp", "udp", "icmp":
		return p, nil
	case "all":
		if allowAll {
			return "all", nil
		}
	}
	return "", fmt.Errorf("invalid protocol: %s", p)
}

func validateTarget(t string) (string, error) {
	t = strings.ToUpper(strings.TrimSpace(t))
	switch t {
	case "ACCEPT", "DROP", "REJECT", "RETURN":
		return t, nil
	}
	return "", fmt.Errorf("invalid target: %s", t)
}

func validateTable(t string) (string, error) {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" {
		return "filter", nil
	}
	switch t {
	case "filter", "nat", "mangle":
		return t, nil
	}
	return "", fmt.Errorf("invalid iptables table: %s", t)
}

func (m *Manager) getPending(hostID string) *model.PendingConfirmState {
	m.mu.Lock()
	defer m.mu.Unlock()
	job, ok := m.pending[hostID]
	if !ok {
		return nil
	}
	rem := int(time.Until(job.ExpiresAt).Seconds())
	if rem <= 0 {
		delete(m.pending, hostID)
		return nil
	}
	return &model.PendingConfirmState{
		Token:       job.Token,
		SnapshotID:  job.TargetSnapshotID,
		ExpiresAt:   job.ExpiresAt,
		SecondsLeft: rem,
	}
}

const firewallProbeScript = `
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
run_t() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 5 "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout 5 "$@"
  else
    "$@"
  fi
}

echo "===WEBOPS_FW_META==="
echo "OS=$(uname -s 2>/dev/null || echo Linux)"
FWD_ON=0
if command -v firewall-cmd >/dev/null 2>&1 && run_t systemctl is-active --quiet firewalld 2>/dev/null; then
  FWD_ON=1
  echo "FIREWALLD_ACTIVE=1"
  echo "FIREWALLD_BACKEND=$(grep -E '^FirewallBackend=' /etc/firewalld/firewalld.conf 2>/dev/null | cut -d= -f2 || echo nftables)"
else
  echo "FIREWALLD_ACTIVE=0"
fi
if command -v iptables >/dev/null 2>&1; then
  echo "IPTABLES_AVAIL=1"
  echo "IPTABLES_VER=$(run_t iptables --version 2>/dev/null | head -n 1)"
else
  echo "IPTABLES_AVAIL=0"
fi
if command -v nft >/dev/null 2>&1; then
  echo "NFT_AVAIL=1"
  if run_t systemctl is-active --quiet nftables 2>/dev/null; then
    echo "NFT_ACTIVE=1"
  else
    echo "NFT_ACTIVE=0"
  fi
else
  echo "NFT_AVAIL=0"
  echo "NFT_ACTIVE=0"
fi
UFW_ON=0
if command -v ufw >/dev/null 2>&1 && run_t ufw status 2>/dev/null | grep -qi "Status: active"; then
  UFW_ON=1
fi
echo "UFW_ACTIVE=$UFW_ON"
DK_ON=0
if command -v docker >/dev/null 2>&1 && ( [ -S /var/run/docker.sock ] || run_t systemctl is-active --quiet docker 2>/dev/null ); then
  if run_t docker info >/dev/null 2>&1; then
    DK_ON=1
  fi
fi
echo "DOCKER_RUNNING=$DK_ON"

IPT_PERSIST=0
IPT_PERSIST_MODE="none"
if [ "$FWD_ON" = "1" ]; then
  IPT_PERSIST=1
  IPT_PERSIST_MODE="firewalld"
elif [ "$UFW_ON" = "1" ]; then
  IPT_PERSIST=1
  IPT_PERSIST_MODE="ufw"
elif command -v systemctl >/dev/null 2>&1 && (run_t systemctl is-enabled --quiet netfilter-persistent 2>/dev/null || run_t systemctl is-enabled --quiet iptables-persistent 2>/dev/null); then
  IPT_PERSIST=1
  IPT_PERSIST_MODE="netfilter-persistent"
elif command -v systemctl >/dev/null 2>&1 && run_t systemctl is-enabled --quiet iptables 2>/dev/null; then
  IPT_PERSIST=1
  IPT_PERSIST_MODE="iptables-service"
elif [ -f /etc/systemd/system/webops-iptables-firewall.service ]; then
  IPT_PERSIST=1
  IPT_PERSIST_MODE="webops"
fi
echo "IPT_PERSIST=$IPT_PERSIST"
echo "IPT_PERSIST_MODE=$IPT_PERSIST_MODE"

NFT_PERSIST=0
NFT_PERSIST_MODE="none"
if command -v systemctl >/dev/null 2>&1 && run_t systemctl is-enabled --quiet nftables 2>/dev/null && ( [ -s /etc/nftables.conf ] || [ -s /etc/sysconfig/nftables.conf ] ); then
  NFT_PERSIST=1
  if [ -s /etc/nftables.conf ] && grep -q 'webops-managed-nftables-persist' /etc/nftables.conf 2>/dev/null; then
    NFT_PERSIST_MODE="webops"
  else
    NFT_PERSIST_MODE="nftables.service"
  fi
fi
echo "NFT_PERSIST=$NFT_PERSIST"
echo "NFT_PERSIST_MODE=$NFT_PERSIST_MODE"

DK_PERSIST=0
DK_PERSIST_MODE="none"
if [ -f /etc/systemd/system/webops-docker-firewall.service ]; then
  DK_PERSIST=1
  DK_PERSIST_MODE="webops"
elif [ "$IPT_PERSIST_MODE" = "netfilter-persistent" ] && [ -s /etc/iptables/rules.v4 ] && grep -qE 'DOCKER-USER' /etc/iptables/rules.v4 2>/dev/null; then
  DK_PERSIST=1
  DK_PERSIST_MODE="system"
elif [ "$IPT_PERSIST_MODE" = "iptables-service" ] && [ -s /etc/sysconfig/iptables ] && grep -qE 'DOCKER-USER' /etc/sysconfig/iptables 2>/dev/null; then
  DK_PERSIST=1
  DK_PERSIST_MODE="system"
fi
echo "DOCKER_PERSIST=$DK_PERSIST"
echo "DOCKER_PERSIST_MODE=$DK_PERSIST_MODE"

echo "===WEBOPS_FWD_DEFAULT==="
if [ "$FWD_ON" = "1" ]; then run_t firewall-cmd --get-default-zone 2>/dev/null || true; fi
echo "===WEBOPS_FWD_ACTIVE==="
if [ "$FWD_ON" = "1" ]; then run_t firewall-cmd --get-active-zones 2>/dev/null || true; fi
echo "===WEBOPS_FWD_ZONES==="
if [ "$FWD_ON" = "1" ]; then run_t firewall-cmd --list-all-zones 2>/dev/null || true; fi
echo "===WEBOPS_FWD_ZONES_PERM==="
if [ "$FWD_ON" = "1" ]; then run_t firewall-cmd --permanent --list-all-zones 2>/dev/null || true; fi
echo "===WEBOPS_IPTABLES_SAVE==="
run_t iptables-save -c 2>/dev/null || true
echo "===WEBOPS_NFT_RULESET==="
if command -v nft >/dev/null 2>&1; then run_t nft -a list ruleset 2>/dev/null || true; fi
echo "===WEBOPS_DOCKER_PS==="
if [ "$DK_ON" = "1" ]; then run_t docker ps --format '{{.ID}}	{{.Names}}	{{.Image}}	{{.Ports}}' 2>/dev/null || true; fi
`

const netOverviewExtraScript = `
if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
  echo "===WEBOPS_NET_ADDR==="
  echo "FORMAT=DARWIN_IFCONFIG"
  run_t ifconfig -a 2>/dev/null || true
  echo "===WEBOPS_NET_ROUTE==="
  echo "FORMAT=DARWIN_NETSTAT_RN"
  run_t netstat -rn -f inet 2>/dev/null || true
  run_t netstat -rn -f inet6 2>/dev/null | head -n 120 || true
  echo "===WEBOPS_NET_LISTEN==="
  echo "FORMAT=DARWIN_NETSTAT_V"
  run_t netstat -anv -p tcp 2>/dev/null || run_t netstat -an -p tcp 2>/dev/null || true
  run_t netstat -anv -p udp 2>/dev/null || run_t netstat -an -p udp 2>/dev/null || true
  echo "===WEBOPS_NET_ESTAB==="
  echo "FORMAT=DARWIN_NETSTAT_V"
  (run_t netstat -anv -p tcp 2>/dev/null || run_t netstat -an -p tcp 2>/dev/null) | grep ESTABLISHED | head -n 2000 || true
else
  echo "===WEBOPS_NET_ADDR==="
  run_t ip -o link show 2>/dev/null || true
  run_t ip -o addr show 2>/dev/null || true
  echo "===WEBOPS_NET_ROUTE==="
  run_t ip route show 2>/dev/null || true
  echo "===WEBOPS_NET_LISTEN==="
  run_t ss -H -tulnp 2>/dev/null || run_t netstat -tulnp 2>/dev/null | tail -n +3 || true
  echo "===WEBOPS_NET_ESTAB==="
  if command -v ss >/dev/null 2>&1; then
    (run_t ss -H -ntu state established 2>/dev/null || run_t ss -ntu state established 2>/dev/null | tail -n +2) | head -n 2000 || true
  elif command -v netstat >/dev/null 2>&1; then
    run_t netstat -ntu 2>/dev/null | awk '$6 == "ESTABLISHED"' | head -n 2000 || true
  fi
fi
`

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	cur := ""
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimSpace(buf.String())
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===WEBOPS_") && strings.HasSuffix(trim, "===") {
			flush()
			cur = strings.Trim(trim, "=")
			buf.Reset()
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

// InspectFirewall runs a read-only probe via SSH and returns the parsed FirewallState.
func (m *Manager) InspectFirewall(ctx context.Context, host *model.Host, lang string, useSudo bool) (*model.FirewallState, error) {
	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, firewallProbeScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe firewall failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	sec := splitSections(stdout)
	return m.buildFirewallState(host, sec, lang, true, useSudo)
}

// InspectNetworkOverview gathers interfaces, routes, listening ports, Docker ports,
// active connection peers, and firewall exposure audit in one SSH round-trip.
func (m *Manager) InspectNetworkOverview(ctx context.Context, host *model.Host, lang string, useSudo bool) (*model.NetworkOverview, error) {
	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, firewallProbeScript+"\n"+netOverviewExtraScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe network failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	sec := splitSections(stdout)
	fw, err := m.buildFirewallState(host, sec, lang, true, useSudo)
	if err != nil {
		return nil, err
	}
	ifaces, routes := ParseInterfacesAndRoutes(sec["WEBOPS_NET_ADDR"], sec["WEBOPS_NET_ROUTE"])
	listenPorts, topPeers := ParseListeningAndPeers(sec["WEBOPS_NET_LISTEN"], sec["WEBOPS_NET_ESTAB"])
	evaluatedPorts := EvaluateExposure(listenPorts, fw.DockerPorts, fw, lang)

	return &model.NetworkOverview{
		HostID:         host.ID,
		HostName:       host.Name,
		Interfaces:     ifaces,
		Routes:         routes,
		ListeningPorts: evaluatedPorts,
		DockerPorts:    fw.DockerPorts,
		TopPeers:       topPeers,
		Firewall:       fw,
		CollectedAt:    time.Now().UTC(),
	}, nil
}

func (m *Manager) buildFirewallState(host *model.Host, sec map[string]string, lang string, autoCaptureBaseline bool, useSudo bool) (*model.FirewallState, error) {
	meta := make(map[string]string)
	for _, line := range strings.Split(sec["WEBOPS_FW_META"], "\n") {
		if kv := strings.SplitN(strings.TrimSpace(line), "=", 2); len(kv) == 2 {
			meta[kv[0]] = strings.TrimSpace(kv[1])
		}
	}

	sshPort := host.Port
	if sshPort <= 0 {
		sshPort = 22
	}
	dockerPersistMode := meta["DOCKER_PERSIST_MODE"]
	if dockerPersistMode == "" {
		if meta["DOCKER_PERSIST"] == "1" {
			dockerPersistMode = "webops"
		} else {
			dockerPersistMode = "none"
		}
	}
	iptPersistMode := meta["IPT_PERSIST_MODE"]
	if iptPersistMode == "" {
		iptPersistMode = "none"
	}
	nftPersistMode := meta["NFT_PERSIST_MODE"]
	if nftPersistMode == "" {
		nftPersistMode = "none"
	}

	fw := &model.FirewallState{
		HostID:                 host.ID,
		HostName:               host.Name,
		SSHPort:                sshPort,
		FirewalldActive:        meta["FIREWALLD_ACTIVE"] == "1",
		FirewalldBackend:       meta["FIREWALLD_BACKEND"],
		NFTablesAvailable:      meta["NFT_AVAIL"] == "1",
		NFTablesActive:         meta["NFT_ACTIVE"] == "1",
		IPTablesAvailable:      meta["IPTABLES_AVAIL"] == "1",
		UFWActive:              meta["UFW_ACTIVE"] == "1",
		DockerRunning:          meta["DOCKER_RUNNING"] == "1",
		DockerPersistUnit:      meta["DOCKER_PERSIST"] == "1" || (dockerPersistMode != "" && dockerPersistMode != "none"),
		DockerPersistMode:      dockerPersistMode,
		IPTablesPersistEnabled: meta["IPT_PERSIST"] == "1" || (iptPersistMode != "" && iptPersistMode != "none"),
		IPTablesPersistMode:    iptPersistMode,
		NFTablesPersistEnabled: meta["NFT_PERSIST"] == "1" || (nftPersistMode != "" && nftPersistMode != "none"),
		NFTablesPersistMode:    nftPersistMode,
		Zones:                  []model.FirewalldZone{},
		NFTablesTables:         []model.NFTablesTable{},
		IPTablesChains:         []model.IPTablesChain{},
		DockerPorts:            []model.DockerPortMapping{},
		DockerUserRules:        []model.IPTablesRule{},
		RawIPTablesSave:        sec["WEBOPS_IPTABLES_SAVE"],
		RawFirewalldText:       sec["WEBOPS_FWD_ZONES"],
		RawNFTablesRuleset:     sec["WEBOPS_NFT_RULESET"],
		CollectedAt:            time.Now().UTC(),
		Warnings:               []string{},
	}

	if ver := meta["IPTABLES_VER"]; ver != "" {
		if strings.Contains(ver, "nf_tables") {
			fw.IPTablesVariant = "nf_tables"
		} else {
			fw.IPTablesVariant = "legacy"
		}
	}

	if fw.FirewalldActive {
		fw.Zones = ParseFirewalldZones(sec["WEBOPS_FWD_ZONES"], sec["WEBOPS_FWD_DEFAULT"], sec["WEBOPS_FWD_ACTIVE"])
		permZones := ParseFirewalldZones(sec["WEBOPS_FWD_ZONES_PERM"], sec["WEBOPS_FWD_DEFAULT"], sec["WEBOPS_FWD_ACTIVE"])
		permMap := make(map[string]model.FirewalldZone)
		for _, pz := range permZones {
			permMap[pz.Name] = pz
		}
		for i := range fw.Zones {
			if pz, ok := permMap[fw.Zones[i].Name]; ok {
				b1, _ := json.Marshal(fw.Zones[i].Ports)
				b2, _ := json.Marshal(pz.Ports)
				s1, _ := json.Marshal(fw.Zones[i].Services)
				s2, _ := json.Marshal(pz.Services)
				r1, _ := json.Marshal(fw.Zones[i].RichRules)
				r2, _ := json.Marshal(pz.RichRules)
				if string(b1) != string(b2) || string(s1) != string(s2) || string(r1) != string(r2) || fw.Zones[i].Masquerade != pz.Masquerade {
					fw.Zones[i].PermanentDiff = true
				}
			}
		}
	}

	if fw.RawIPTablesSave != "" {
		fw.IPTablesChains = ParseIPTablesSave(fw.RawIPTablesSave)
		for _, ch := range fw.IPTablesChains {
			if ch.Table == "filter" && ch.Name == "DOCKER-USER" {
				fw.DockerUserRules = ch.Rules
			}
			if ch.ManagedBy == "k8s" || ch.ManagedBy == "cni" {
				fw.K8sDetected = true
			}
		}
	}

	hasNativeUserNFT := false
	if fw.RawNFTablesRuleset != "" {
		fw.NFTablesTables = ParseNFTablesRuleset(fw.RawNFTablesRuleset)
		for _, tbl := range fw.NFTablesTables {
			if tbl.ManagedBy == "k8s" || tbl.ManagedBy == "cni" {
				fw.K8sDetected = true
			}
			if tbl.ManagedBy == "" && len(tbl.Chains) > 0 {
				hasNativeUserNFT = true
			}
		}
	}

	if fw.FirewalldActive {
		fw.PrimaryEngine = "firewalld"
	} else if fw.NFTablesActive || (hasNativeUserNFT && fw.IPTablesVariant != "legacy") {
		fw.PrimaryEngine = "nftables"
	} else if fw.IPTablesAvailable {
		fw.PrimaryEngine = "iptables"
	} else if fw.NFTablesAvailable {
		fw.PrimaryEngine = "nftables"
	} else {
		fw.PrimaryEngine = "none"
	}

	if sec["WEBOPS_DOCKER_PS"] != "" {
		fw.DockerPorts = ParseDockerPorts(sec["WEBOPS_DOCKER_PS"])
	}

	if strings.EqualFold(meta["OS"], "Darwin") {
		fw.Warnings = append(fw.Warnings, i18n.L(lang,
			"当前主机为 macOS：已完整采集网卡、路由、监听端口与活跃连接；防火墙规则可视化编排（firewalld / nftables / iptables）仅适用于 Linux 主机。",
			"This host runs macOS: interfaces, routes, listening ports, and active peers are collected natively; visual firewall rule editing (firewalld / nftables / iptables) applies to Linux hosts only."))
	}

	if fw.UFWActive {
		fw.Warnings = append(fw.Warnings, i18n.L(lang, "检测到主机同时启用了 UFW，直接修改 iptables 可能与 UFW 产生冲突。", "UFW is active on this host; editing iptables directly may conflict with UFW."))
	}
	if !useSudo && strings.TrimSpace(host.Username) != "root" &&
		(fw.FirewalldActive || fw.IPTablesAvailable || fw.NFTablesAvailable) &&
		fw.RawFirewalldText == "" && fw.RawIPTablesSave == "" && fw.RawNFTablesRuleset == "" {
		fw.Warnings = append(fw.Warnings, i18n.L(lang,
			"当前以非 root 用户（未开启 sudo）采集，部分需要 root 权限的防火墙规则可能无法读取或修改；如需管理规则请在顶部开启「sudo」开关。",
			"Probing as non-root with sudo OFF; root-only firewall rules may be hidden or read-only. Enable the 'sudo' toggle in the header if needed."))
	}
	if fw.IPTablesVariant == "legacy" && (fw.NFTablesActive || hasNativeUserNFT) {
		fw.Warnings = append(fw.Warnings, i18n.L(lang, "检测到双后端并存：iptables-legacy 与 nftables 同时生效，规则分别位于两套内核表中，请留意规则生效顺序。", "Dual firewall backend detected: iptables-legacy and nftables are both active in separate kernel tables."))
	}
	// Detect DOCKER-USER pitfalls: (1) missing FORWARD -> DOCKER-USER jump, (2) post-DNAT --dport matching a remapped HostPort
	if len(fw.DockerUserRules) > 0 {
		hasUserRule := false
		for _, r := range fw.DockerUserRules {
			if r.Target != "RETURN" {
				hasUserRule = true
				break
			}
		}
		if hasUserRule {
			forwardJumpsDU := false
			for _, ch := range fw.IPTablesChains {
				if ch.Table == "filter" && ch.Name == "FORWARD" {
					for _, fr := range ch.Rules {
						if fr.Target == "DOCKER-USER" {
							forwardJumpsDU = true
							break
						}
					}
				}
			}
			if !forwardJumpsDU {
				fw.Warnings = append(fw.Warnings, i18n.L(lang,
					"检测到 filter/FORWARD 链未跳转到 DOCKER-USER，导致 DOCKER-USER 规则不会生效；重新应用一次策略将自动补齐 FORWARD -> DOCKER-USER 跳转。",
					"filter/FORWARD does not jump to DOCKER-USER, so DOCKER-USER rules will not execute. Re-applying any DOCKER-USER rule will restore the jump."))
			}
			warnedPorts := make(map[int]bool)
			for _, r := range fw.DockerUserRules {
				if r.DPort == "" || strings.Contains(r.RawSpec, "--ctorigdstport") || !strings.Contains(r.RawSpec, "--dport") {
					continue
				}
				for _, dp := range fw.DockerPorts {
					if dp.HostPort > 0 && dp.ContainerPort > 0 && dp.HostPort != dp.ContainerPort &&
						portMatchesSpec(dp.HostPort, r.DPort) && !portMatchesSpec(dp.ContainerPort, r.DPort) &&
						!warnedPorts[dp.HostPort] {
						warnedPorts[dp.HostPort] = true
						fw.Warnings = append(fw.Warnings, i18n.L(lang,
							fmt.Sprintf("DOCKER-USER 中存在使用 --dport %d 的旧规则，但容器 %s 映射到内部端口 %d。由于 PREROUTING DNAT 先于 DOCKER-USER 执行，--dport 无法命中宿主机端口 %d；请重新点击「限制访问」升级为 --ctorigdstport。", dp.HostPort, dp.ContainerName, dp.ContainerPort, dp.HostPort),
							fmt.Sprintf("DOCKER-USER contains a rule using --dport %d while container %s maps %d->%d. Because PREROUTING DNAT rewrites the port before DOCKER-USER, --dport %d will not match; re-apply Restrict to upgrade to --ctorigdstport.", dp.HostPort, dp.ContainerName, dp.HostPort, dp.ContainerPort, dp.HostPort)))
					}
				}
			}
		}
	}

	combinedRaw := combineRawBackup(fw)
	fw.ConfigHash = ComputeConfigHash(combinedRaw)
	fw.PendingConfirm = m.getPending(host.ID)

	// Reconcile against stored snapshots & drift detection
	if m.store == nil {
		return fw, nil
	}
	activeSnap, err := m.store.GetActiveFirewallSnapshot(host.ID)
	if err == nil && activeSnap != nil {
		fw.ActiveVersion = activeSnap.Version
		fw.ActiveSnapshotID = activeSnap.ID
		if fw.PendingConfirm != nil {
			// Pending WebOps Commit-Confirm change is not external drift
			fw.Drifted = false
		} else {
			expectedHash := activeSnap.ConfigHash
			if activeSnap.RawBackup != "" {
				expectedHash = ComputeConfigHash(activeSnap.RawBackup)
			}
			fw.Drifted = expectedHash != "" && expectedHash != fw.ConfigHash
		}
	} else if autoCaptureBaseline {
		// First time inspecting this host: capture initial baseline v1 automatically
		snaps, _ := m.store.ListFirewallSnapshotSummaries(host.ID, 1)
		if len(snaps) == 0 {
			snap := m.buildSnapshotRecord(host.ID, fw, combinedRaw, i18n.L(lang, "初始基线", "Initial Baseline"), i18n.L(lang, "首次巡检自动抓拍", "Auto-captured on first inspection"), "auto_capture", "system", true)
			if cerr := m.store.CreateFirewallSnapshot(snap); cerr == nil {
				fw.ActiveVersion = snap.Version
				fw.ActiveSnapshotID = snap.ID
				fw.Drifted = false
			}
		}
	}

	return fw, nil
}

func combineRawBackup(fw *model.FirewallState) string {
	var b strings.Builder
	if fw.FirewalldActive && fw.RawFirewalldText != "" {
		b.WriteString("===FIREWALLD===\n")
		b.WriteString(strings.TrimSpace(fw.RawFirewalldText))
		b.WriteString("\n")
	}
	if fw.RawNFTablesRuleset != "" {
		b.WriteString("===NFTABLES===\n")
		b.WriteString(strings.TrimSpace(fw.RawNFTablesRuleset))
		b.WriteString("\n")
	}
	if fw.RawIPTablesSave != "" {
		b.WriteString("===IPTABLES===\n")
		b.WriteString(strings.TrimSpace(fw.RawIPTablesSave))
		b.WriteString("\n")
	}
	// Persist only the user-managed policy plane (including DOCKER-USER and manual non-Docker nat)
	// so snapshots stay compact and match exactly what SwitchVersion restores.
	return NormalizeForDriftHash(b.String())
}

type snapshotPayload struct {
	Engine      string                `json:"engine"`
	Zones       []model.FirewalldZone `json:"zones,omitempty"`
	NFTablesRaw string                `json:"nftablesRaw,omitempty"`
	IPTablesRaw string                `json:"iptablesRaw,omitempty"`
	DockerUser  []model.IPTablesRule  `json:"dockerUser,omitempty"`
}

func (m *Manager) buildSnapshotRecord(hostID string, fw *model.FirewallState, combinedRaw, label, note, source, username string, active bool) *model.FirewallSnapshot {
	// Keep only user-managed sections inside parsed payload so snapshots stay lean and consistent
	filteredIPT := ""
	if fw.RawIPTablesSave != "" {
		filteredIPT = strings.TrimPrefix(NormalizeForDriftHash("===IPTABLES===\n"+fw.RawIPTablesSave), "===IPTABLES===\n")
	}
	filteredNFT := ""
	if fw.RawNFTablesRuleset != "" {
		filteredNFT = strings.TrimPrefix(NormalizeForDriftHash("===NFTABLES===\n"+fw.RawNFTablesRuleset), "===NFTABLES===\n")
	}
	payload := snapshotPayload{
		Engine:      fw.PrimaryEngine,
		Zones:       fw.Zones,
		NFTablesRaw: filteredNFT,
		IPTablesRaw: filteredIPT,
		DockerUser:  fw.DockerUserRules,
	}
	parsedBytes, _ := json.Marshal(payload)
	duBytes, _ := json.Marshal(fw.DockerUserRules)
	return &model.FirewallSnapshot{
		ID:             uuid.NewString(),
		HostID:         hostID,
		Label:          label,
		Note:           note,
		Engine:         fw.PrimaryEngine,
		HasDocker:      fw.DockerRunning,
		IsActive:       active,
		ConfigHash:     fw.ConfigHash,
		RawBackup:      combinedRaw,
		ParsedJSON:     string(parsedBytes),
		DockerUserJSON: string(duBytes),
		Source:         source,
		CreatedBy:      username,
		CreatedAt:      time.Now().UTC(),
	}
}

// CaptureSnapshot creates a new versioned snapshot of the host's live firewall state.
// If the live effective config is identical to the active snapshot and no custom label/note was given,
// returns the existing active snapshot instead of creating a redundant duplicate.
func (m *Manager) CaptureSnapshot(ctx context.Context, host *model.Host, label, note, source, username, lang string, useSudo bool) (*model.FirewallSnapshot, error) {
	fw, err := m.InspectFirewall(ctx, host, lang, useSudo)
	if err != nil {
		return nil, err
	}
	trimmedLabel := strings.TrimSpace(label)
	trimmedNote := strings.TrimSpace(note)
	if activeSnap, err := m.store.GetActiveFirewallSnapshot(host.ID); err == nil && activeSnap != nil {
		activeHash := activeSnap.ConfigHash
		if activeSnap.RawBackup != "" {
			activeHash = ComputeConfigHash(activeSnap.RawBackup)
		}
		isDefaultLabel := trimmedLabel == "" || trimmedLabel == "手动快照" || trimmedLabel == "Manual Snapshot"
		if activeHash == fw.ConfigHash && isDefaultLabel && trimmedNote == "" {
			return activeSnap, nil
		}
	}
	if trimmedLabel == "" {
		trimmedLabel = i18n.L(lang, "手动快照", "Manual Snapshot")
	}
	snap := m.buildSnapshotRecord(host.ID, fw, combineRawBackup(fw), trimmedLabel, trimmedNote, source, username, true)
	if err := m.store.CreateFirewallSnapshot(snap); err != nil {
		return nil, err
	}
	return snap, nil
}

// DiffSnapshots compares any two snapshot IDs (or "live" for current running state).
func (m *Manager) DiffSnapshots(ctx context.Context, host *model.Host, fromID, toID, lang string, useSudo bool) (*model.FirewallDiffResult, error) {
	resolve := func(id string) (label string, raw string, err error) {
		if id == "" || id == "live" {
			fw, err := m.InspectFirewall(ctx, host, lang, useSudo)
			if err != nil {
				return "", "", err
			}
			return i18n.L(lang, "当前运行态 (Live)", "Current Live State"), combineRawBackup(fw), nil
		}
		sn, err := m.store.GetFirewallSnapshot(id)
		if err != nil || sn.HostID != host.ID {
			return "", "", fmt.Errorf("snapshot not found")
		}
		return fmt.Sprintf("v%d · %s", sn.Version, sn.Label), sn.RawBackup, nil
	}
	fromLabel, fromRaw, err := resolve(fromID)
	if err != nil {
		return nil, err
	}
	toLabel, toRaw, err := resolve(toID)
	if err != nil {
		return nil, err
	}
	return DiffFirewallSnapshots(fromLabel, fromRaw, toLabel, toRaw), nil
}

// ApplyOperation validates inputs, runs anti-lockout checks, executes the rule change
// with optional 60s Commit-Confirm auto-rollback, verifies SSH connectivity, and saves a snapshot.
func (m *Manager) ApplyOperation(ctx context.Context, host *model.Host, req ApplyRequest, username, lang string) (*ApplyResult, error) {
	useSudo := resolveUseSudo(req.UseSudo, true)
	curState, err := m.InspectFirewall(ctx, host, lang, useSudo)
	if err != nil {
		return nil, err
	}

	sshPort := host.Port
	if sshPort <= 0 {
		sshPort = 22
	}

	applyCmd, autoLabel, err := buildApplyCommand(req, curState, sshPort, lang)
	if err != nil {
		return nil, err
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = autoLabel
	}

	return m.executeWithCommitConfirm(ctx, host, curState, applyCmd, req.ConfirmTimeoutSec, "", label, req.Note, "apply", username, lang, useSudo)
}

func buildApplyCommand(req ApplyRequest, cur *model.FirewallState, sshPort int, lang string) (cmd string, autoLabel string, err error) {
	switch req.Plane {
	case "firewalld":
		if !cur.FirewalldActive {
			return "", "", fmt.Errorf("%s", i18n.L(lang, "目标主机未运行 firewalld", "firewalld is not active on this host"))
		}
		zone := strings.TrimSpace(req.Zone)
		if zone == "" {
			zone = "public"
			for _, z := range cur.Zones {
				if z.Default {
					zone = z.Name
					break
				}
			}
		}
		if err := validateIdent(zone, "zone"); err != nil {
			return "", "", err
		}
		runBoth := func(flag string) string {
			c := fmt.Sprintf("firewall-cmd --zone=%s %s", shellQuote(zone), flag)
			if req.Permanent {
				c += fmt.Sprintf(" && firewall-cmd --permanent --zone=%s %s", shellQuote(zone), flag)
			}
			return c
		}

		switch req.Action {
		case "add_port", "remove_port":
			if err := validatePortSpec(req.Port); err != nil {
				return "", "", err
			}
			proto, err := validateProtocol(req.Protocol, false)
			if err != nil {
				return "", "", err
			}
			portSpec := strings.ReplaceAll(strings.TrimSpace(req.Port), ":", "-") + "/" + proto
			if req.Action == "remove_port" && !req.ForceOverride && portMatchesSpec(sshPort, req.Port) && proto == "tcp" {
				return "", "", fmt.Errorf("%s", i18n.L(lang, fmt.Sprintf("防锁死保护：禁止直接关闭当前 SSH 端口 %d/tcp（如确需操作请勾选强制覆写）", sshPort), fmt.Sprintf("Anti-lockout guard: refusing to remove current SSH port %d/tcp", sshPort)))
			}
			opFlag := "--add-port=" + shellQuote(portSpec)
			lbl := fmt.Sprintf("firewalld[%s] +%s", zone, portSpec)
			if req.Action == "remove_port" {
				opFlag = "--remove-port=" + shellQuote(portSpec)
				lbl = fmt.Sprintf("firewalld[%s] -%s", zone, portSpec)
			}
			return runBoth(opFlag), lbl, nil

		case "add_service", "remove_service":
			svc := strings.TrimSpace(req.Service)
			if err := validateIdent(svc, "service"); err != nil {
				return "", "", err
			}
			if req.Action == "remove_service" && !req.ForceOverride && svc == "ssh" && sshPort == 22 {
				return "", "", fmt.Errorf("%s", i18n.L(lang, "防锁死保护：禁止直接移除 ssh 服务", "Anti-lockout guard: refusing to remove ssh service"))
			}
			opFlag := "--add-service=" + shellQuote(svc)
			lbl := fmt.Sprintf("firewalld[%s] +svc:%s", zone, svc)
			if req.Action == "remove_service" {
				opFlag = "--remove-service=" + shellQuote(svc)
				lbl = fmt.Sprintf("firewalld[%s] -svc:%s", zone, svc)
			}
			return runBoth(opFlag), lbl, nil

		case "add_source", "remove_source":
			src := strings.TrimSpace(req.Source)
			if src == "" {
				return "", "", fmt.Errorf("source IP/CIDR is required")
			}
			if err := validateCIDRorIP(src); err != nil {
				return "", "", err
			}
			opFlag := "--add-source=" + shellQuote(src)
			lbl := fmt.Sprintf("firewalld[%s] +src:%s", zone, src)
			if req.Action == "remove_source" {
				opFlag = "--remove-source=" + shellQuote(src)
				lbl = fmt.Sprintf("firewalld[%s] -src:%s", zone, src)
			}
			return runBoth(opFlag), lbl, nil

		case "add_rich_rule", "remove_rich_rule":
			rr := strings.TrimSpace(req.RichRule)
			if rr == "" {
				// Build rich rule from visual form fields
				parts := []string{"rule", `family="ipv4"`}
				if strings.TrimSpace(req.Source) != "" {
					if err := validateCIDRorIP(req.Source); err != nil {
						return "", "", err
					}
					parts = append(parts, fmt.Sprintf(`source address="%s"`, strings.TrimSpace(req.Source)))
				}
				if strings.TrimSpace(req.Port) != "" {
					if err := validatePortSpec(req.Port); err != nil {
						return "", "", err
					}
					proto, err := validateProtocol(req.Protocol, false)
					if err != nil {
						return "", "", err
					}
					parts = append(parts, fmt.Sprintf(`port port="%s" protocol="%s"`, strings.ReplaceAll(strings.TrimSpace(req.Port), ":", "-"), proto))
				}
				act := strings.ToLower(strings.TrimSpace(req.Target))
				if act != "accept" && act != "drop" && act != "reject" {
					act = "accept"
				}
				parts = append(parts, act)
				rr = strings.Join(parts, " ")
			}
			if !safeRichRuleRe.MatchString(rr) {
				return "", "", fmt.Errorf("invalid rich rule syntax")
			}
			opFlag := "--add-rich-rule=" + shellQuote(rr)
			lbl := fmt.Sprintf("firewalld[%s] +rich", zone)
			if req.Action == "remove_rich_rule" {
				opFlag = "--remove-rich-rule=" + shellQuote(rr)
				lbl = fmt.Sprintf("firewalld[%s] -rich", zone)
			}
			return runBoth(opFlag), lbl, nil

		case "set_masquerade":
			opFlag := "--remove-masquerade"
			lbl := fmt.Sprintf("firewalld[%s] masquerade=off", zone)
			if req.Masquerade {
				opFlag = "--add-masquerade"
				lbl = fmt.Sprintf("firewalld[%s] masquerade=on", zone)
			}
			return runBoth(opFlag), lbl, nil

		case "set_default_zone":
			return "firewall-cmd --set-default-zone=" + shellQuote(zone), "firewalld default=" + zone, nil

		case "runtime_to_permanent":
			return "firewall-cmd --runtime-to-permanent", "firewalld runtime->permanent", nil

		default:
			return "", "", fmt.Errorf("unsupported firewalld action: %s", req.Action)
		}

	case "nftables":
		if !cur.NFTablesAvailable {
			return "", "", fmt.Errorf("%s", i18n.L(lang, "目标主机未安装 nftables (nft)", "nftables (nft) is not available on this host"))
		}
		switch req.Action {
		case "init_table":
			// Safely initialize a dedicated inet webops table with policy accept and SSH protection
			script := fmt.Sprintf(`nft add table inet webops
nft add chain inet webops input '{ type filter hook input priority 0; policy accept; }'
nft list chain inet webops input | grep -q 'established,related' || nft add rule inet webops input ct state established,related counter accept
nft list chain inet webops input | grep -q 'iifname "lo"' || nft add rule inet webops input iifname "lo" counter accept
nft list chain inet webops input | grep -q 'tcp dport %d ' || nft add rule inet webops input tcp dport %d counter accept comment "webops-ssh"`, sshPort, sshPort)
			return script, "nftables init inet/webops", nil

		case "persist_ruleset":
			if cur.NFTablesPersistEnabled && cur.NFTablesPersistMode != "webops" && !req.ForceOverride {
				mode := cur.NFTablesPersistMode
				if mode == "" {
					mode = "nftables.service"
				}
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					fmt.Sprintf("检测到宿主机已启用 nftables 持久化 (%s)，为避免覆盖已有系统配置，WebOps 不再介入", mode),
					fmt.Sprintf("Host already has nftables persistence enabled (%s); WebOps refuses to overwrite existing config", mode)))
			}
			hasManagedNFT := cur.DockerRunning || cur.K8sDetected || cur.FirewalldActive || HasManagedIPTablesChains(cur.IPTablesChains)
			if !hasManagedNFT {
				for _, t := range cur.NFTablesTables {
					if t.ManagedBy != "" {
						hasManagedNFT = true
						break
					}
				}
			}
			bakCmd := `[ -f /etc/nftables.conf ] && [ ! -f /etc/nftables.conf.webops.bak ] && ! grep -q 'webops-managed-nftables-persist' /etc/nftables.conf 2>/dev/null && cp -a /etc/nftables.conf /etc/nftables.conf.webops.bak || true`
			if hasManagedNFT {
				safeNFT := BuildSafeNFTUserTableRestore(cur.RawNFTablesRuleset, cur.NFTablesTables)
				if strings.TrimSpace(safeNFT) == "" {
					return "", "", fmt.Errorf("%s", i18n.L(lang,
						"当前没有可持久化的用户自建 nftables 表（Docker/K8s/firewalld 托管表不写入 /etc/nftables.conf）",
						"No user-managed nftables tables to persist (Docker/K8s/firewalld managed tables are excluded)"))
				}
				b64 := base64.StdEncoding.EncodeToString([]byte("#!/usr/sbin/nft -f\n# webops-managed-nftables-persist\n" + safeNFT + "\n"))
				script := fmt.Sprintf(`%s
printf '%%s' %s | base64 -d > /etc/nftables.conf
chmod 644 /etc/nftables.conf
if command -v systemctl >/dev/null 2>&1; then systemctl enable nftables 2>/dev/null || true; fi`, bakCmd, shellQuote(b64))
				return script, "nftables persist user tables to /etc/nftables.conf", nil
			}
			script := fmt.Sprintf(`%s
printf '#!/usr/sbin/nft -f\n# webops-managed-nftables-persist\nflush ruleset\n' > /etc/nftables.conf
nft list ruleset >> /etc/nftables.conf
if command -v systemctl >/dev/null 2>&1; then systemctl enable nftables 2>/dev/null || true; fi`, bakCmd)
			return script, "nftables persist /etc/nftables.conf", nil

		case "disable_nft_persist":
			if cur.NFTablesPersistEnabled && cur.NFTablesPersistMode != "webops" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					fmt.Sprintf("当前 nftables 持久化由系统配置 (%s) 管理，WebOps 不会关闭用户已有系统配置", cur.NFTablesPersistMode),
					fmt.Sprintf("Current nftables persistence is managed by host system (%s); WebOps refuses to disable existing system config", cur.NFTablesPersistMode)))
			}
			script := `if command -v systemctl >/dev/null 2>&1; then systemctl disable nftables 2>/dev/null || true; fi
if [ -f /etc/nftables.conf.webops.bak ]; then
  mv -f /etc/nftables.conf.webops.bak /etc/nftables.conf
elif [ -f /etc/nftables.conf ] && grep -q 'webops-managed-nftables-persist' /etc/nftables.conf 2>/dev/null; then
  rm -f /etc/nftables.conf
fi`
			return script, "nftables disable persistence", nil

		case "add_rule":
			fam, err := validateNFTFamily(req.Family)
			if err != nil {
				return "", "", err
			}
			tbl := strings.TrimSpace(req.Table)
			ch := strings.TrimSpace(req.Chain)
			if err := validateIdent(tbl, "table"); err != nil {
				return "", "", err
			}
			if err := validateIdent(ch, "chain"); err != nil {
				return "", "", err
			}
			for _, t := range cur.NFTablesTables {
				if t.Family == fam && t.Name == tbl && t.ManagedBy != "" {
					return "", "", fmt.Errorf("%s", i18n.L(lang,
						fmt.Sprintf("表 %s/%s 由 %s 自动托管，禁止直接修改", fam, tbl, t.ManagedBy),
						fmt.Sprintf("Table %s/%s is auto-managed by %s (read-only)", fam, tbl, t.ManagedBy)))
				}
			}
			expr, verdict, err := buildNFTRuleExpr(req, fam, sshPort, ch, lang)
			if err != nil {
				return "", "", err
			}
			op := "add"
			if req.Position == 1 {
				op = "insert"
			}
			cmd = fmt.Sprintf("nft %s rule %s %s %s %s", op, fam, shellQuote(tbl), shellQuote(ch), expr)
			return cmd, fmt.Sprintf("nft[%s/%s/%s] +%s", fam, tbl, ch, verdict), nil

		case "delete_rule":
			fam, err := validateNFTFamily(req.Family)
			if err != nil {
				return "", "", err
			}
			tbl := strings.TrimSpace(req.Table)
			ch := strings.TrimSpace(req.Chain)
			if err := validateIdent(tbl, "table"); err != nil {
				return "", "", err
			}
			if err := validateIdent(ch, "chain"); err != nil {
				return "", "", err
			}
			if req.Handle <= 0 {
				return "", "", fmt.Errorf("valid nft rule handle is required")
			}
			for _, t := range cur.NFTablesTables {
				if t.Family == fam && t.Name == tbl {
					if t.ManagedBy != "" {
						return "", "", fmt.Errorf("%s", i18n.L(lang,
							fmt.Sprintf("表 %s/%s 由 %s 自动托管，禁止直接修改", fam, tbl, t.ManagedBy),
							fmt.Sprintf("Table %s/%s is auto-managed by %s (read-only)", fam, tbl, t.ManagedBy)))
					}
					if !req.ForceOverride {
						for _, c := range t.Chains {
							if c.Name == ch && strings.EqualFold(c.Hook, "input") && strings.EqualFold(c.Policy, "drop") {
								for _, r := range c.Rules {
									if r.Handle == req.Handle && strings.EqualFold(r.Action, "accept") && r.DPort != "" && portMatchesSpec(sshPort, r.DPort) {
										return "", "", fmt.Errorf("%s", i18n.L(lang,
											fmt.Sprintf("防锁死保护：input 链默认策略为 drop，禁止直接删除 SSH(%d) 放行规则", sshPort),
											fmt.Sprintf("Anti-lockout guard: input chain policy is drop, refusing to delete SSH(%d) accept rule", sshPort)))
									}
								}
							}
						}
					}
				}
			}
			cmd = fmt.Sprintf("nft delete rule %s %s %s handle %d", fam, shellQuote(tbl), shellQuote(ch), req.Handle)
			return cmd, fmt.Sprintf("nft[%s/%s/%s] -handle#%d", fam, tbl, ch, req.Handle), nil

		default:
			return "", "", fmt.Errorf("unsupported nftables action: %s", req.Action)
		}

	case "iptables":
		if req.Action == "disable_iptables_persist" {
			if cur.IPTablesPersistEnabled && cur.IPTablesPersistMode != "webops" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					fmt.Sprintf("当前宿主机持久化由系统服务 (%s) 管理，WebOps 不会关闭用户已有系统配置", cur.IPTablesPersistMode),
					fmt.Sprintf("Host iptables persistence is managed by system service (%s); WebOps refuses to disable existing system config", cur.IPTablesPersistMode)))
			}
			script := `if command -v systemctl >/dev/null 2>&1; then systemctl disable --now webops-iptables-firewall.service 2>/dev/null || true; fi
rm -f /etc/systemd/system/webops-iptables-firewall.service /etc/webops/iptables-user.sh
if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi`
			return script, "host iptables disable systemd persistence", nil
		}
		if req.Action == "install_iptables_persist" {
			if !cur.IPTablesAvailable {
				return "", "", fmt.Errorf("iptables is not available on this host")
			}
			if cur.IPTablesPersistEnabled && cur.IPTablesPersistMode != "webops" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					fmt.Sprintf("检测到宿主机已启用防火墙持久化 (%s)，为避免冲突，WebOps 不再介入", cur.IPTablesPersistMode),
					fmt.Sprintf("Host already has firewall persistence enabled (%s); WebOps will not override existing config", cur.IPTablesPersistMode)))
			}
			safeLines := BuildSafeIPTablesUserRestore(cur.RawIPTablesSave, cur.IPTablesChains, cur.DockerUserRules, cur.DockerRunning)
			if len(safeLines) == 0 {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					"未能生成可持久化的宿主机用户策略规则，请先刷新防火墙状态",
					"Unable to build user-policy iptables restore script; please refresh firewall state first"))
			}
			restoreBody := "#!/bin/sh\nset -e\n" + strings.Join(safeLines, "\n") + "\n"
			b64 := base64.StdEncoding.EncodeToString([]byte(restoreBody))
			script := fmt.Sprintf(`mkdir -p /etc/webops
printf '%%s' %s | base64 -d > /etc/webops/iptables-user.sh
chmod 755 /etc/webops/iptables-user.sh
cat > /etc/systemd/system/webops-iptables-firewall.service << 'EOF'
[Unit]
Description=WebOps Host iptables User-Policy Persistence
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/etc/webops/iptables-user.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl reenable webops-iptables-firewall.service && systemctl restart webops-iptables-firewall.service`, shellQuote(b64))
			return script, "host iptables systemd persistence", nil
		}
		table, err := validateTable(req.Table)
		if err != nil {
			return "", "", err
		}
		chain := strings.TrimSpace(req.Chain)
		if chain == "" {
			chain = "INPUT"
		}
		if err := validateIdent(chain, "chain"); err != nil {
			return "", "", err
		}
		if mgr := ClassifyManagedChain(chain); mgr != "" {
			switch mgr {
			case "docker":
				return "", "", fmt.Errorf("%s", i18n.L(lang, "DOCKER 链由 Docker 引擎自动维护，请使用 DOCKER-USER 链配置容器策略", "DOCKER chain is managed by Docker daemon; manage container policies in DOCKER-USER"))
			default:
				return "", "", fmt.Errorf("%s", i18n.L(lang, fmt.Sprintf("%s 链由 K8s/CNI (%s) 自动托管，禁止手工修改", chain, mgr), fmt.Sprintf("Chain %s is auto-managed by K8s/CNI (%s) and read-only", chain, mgr)))
			}
		}

		switch req.Action {
		case "add_rule":
			args, err := buildIPTablesRuleArgs(req, sshPort, chain, lang)
			if err != nil {
				return "", "", err
			}
			op := "-A " + shellQuote(chain)
			if req.Position > 0 {
				op = fmt.Sprintf("-I %s %d", shellQuote(chain), req.Position)
			}
			cmd = fmt.Sprintf("iptables -t %s %s %s", table, op, args)
			return cmd, fmt.Sprintf("iptables[%s/%s] +%s", table, chain, strings.ToUpper(req.Target)), nil

		case "delete_rule":
			if req.Position <= 0 {
				return "", "", fmt.Errorf("valid rule position is required")
			}
			// Anti-lockout guard on INPUT chain
			if !req.ForceOverride && table == "filter" && chain == "INPUT" {
				for _, ch := range cur.IPTablesChains {
					if ch.Table == "filter" && ch.Name == "INPUT" && req.Position <= len(ch.Rules) {
						r := ch.Rules[req.Position-1]
						if r.Target == "ACCEPT" && r.DPort != "" && portMatchesSpec(sshPort, r.DPort) && ch.Policy != "ACCEPT" {
							return "", "", fmt.Errorf("%s", i18n.L(lang, fmt.Sprintf("防锁死保护：当前 INPUT 默认策略为 %s，禁止直接删除 SSH(%d) 放行规则", ch.Policy, sshPort), fmt.Sprintf("Anti-lockout guard: INPUT policy is %s, refusing to delete SSH(%d) ACCEPT rule", ch.Policy, sshPort)))
						}
					}
				}
			}
			return fmt.Sprintf("iptables -t %s -D %s %d", table, shellQuote(chain), req.Position), fmt.Sprintf("iptables[%s/%s] -rule#%d", table, chain, req.Position), nil

		case "move_rule":
			if req.Position <= 0 || req.NewPosition <= 0 {
				return "", "", fmt.Errorf("valid position and newPosition are required")
			}
			var targetRule *model.IPTablesRule
			for _, ch := range cur.IPTablesChains {
				if ch.Table == table && ch.Name == chain && req.Position <= len(ch.Rules) {
					r := ch.Rules[req.Position-1]
					targetRule = &r
					break
				}
			}
			if targetRule == nil {
				return "", "", fmt.Errorf("rule #%d not found in %s/%s", req.Position, table, chain)
			}
			// Delete at old position, insert at new position atomically in one shell call
			cmd = fmt.Sprintf("iptables -t %s -D %s %d && iptables -t %s -I %s %d %s",
				table, shellQuote(chain), req.Position, table, shellQuote(chain), req.NewPosition, targetRule.RawSpec)
			return cmd, fmt.Sprintf("iptables[%s/%s] move #%d->#%d", table, chain, req.Position, req.NewPosition), nil

		case "zero_counters":
			return fmt.Sprintf("iptables -t %s -Z %s", table, shellQuote(chain)), fmt.Sprintf("iptables[%s/%s] zero counters", table, chain), nil

		default:
			return "", "", fmt.Errorf("unsupported iptables action: %s", req.Action)
		}

	case "docker_user":
		if !cur.IPTablesAvailable {
			return "", "", fmt.Errorf("iptables is not available on this host")
		}
		ensureDU := "iptables -N DOCKER-USER 2>/dev/null || true; (iptables -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -I FORWARD 1 -j DOCKER-USER); (iptables -C DOCKER-USER -j RETURN 2>/dev/null || iptables -A DOCKER-USER -j RETURN)"

		switch req.Action {
		case "add_docker_rule":
			args, err := buildIPTablesRuleArgs(req, sshPort, "DOCKER-USER", lang)
			if err != nil {
				return "", "", err
			}
			pos := req.Position
			if pos <= 0 {
				pos = 1 // Always insert before trailing RETURN
			}
			cmd = fmt.Sprintf("%s; iptables -I DOCKER-USER %d %s", ensureDU, pos, args)
			return cmd, fmt.Sprintf("DOCKER-USER +%s %s", strings.ToUpper(req.Target), req.Port), nil

		case "delete_docker_rule":
			if req.Position <= 0 {
				return "", "", fmt.Errorf("valid rule position is required")
			}
			if req.Position <= len(cur.DockerUserRules) && cur.DockerUserRules[req.Position-1].Target == "RETURN" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang, "防中断保护：DOCKER-USER 末尾的 RETURN 规则不可删除", "Safety guard: cannot delete trailing RETURN rule in DOCKER-USER"))
			}
			cmd = fmt.Sprintf("iptables -D DOCKER-USER %d; (iptables -C DOCKER-USER -j RETURN 2>/dev/null || iptables -A DOCKER-USER -j RETURN)", req.Position)
			return cmd, fmt.Sprintf("DOCKER-USER -rule#%d", req.Position), nil

		case "restrict_docker_port":
			// One-click restrict a Docker published host port in DOCKER-USER:
			// Use `-m conntrack --ctorigdstport <hostPort>` because Docker PREROUTING DNAT runs BEFORE
			// filter/FORWARD -> DOCKER-USER and rewrites --dport to the container's internal port!
			// 1. Clean up any existing webops-docker-<port>-<proto>-(allow|deny) rules (idempotent upgrade)
			// 2. Insert DROP for all other NEW connections targeting original host port
			// 3. Insert ACCEPT rules ABOVE it for each allowed CIDR + established connections
			if err := validatePortSpec(req.Port); err != nil {
				return "", "", err
			}
			proto, err := validateProtocol(req.Protocol, false)
			if err != nil {
				return "", "", err
			}
			portArg := strings.ReplaceAll(strings.TrimSpace(req.Port), "-", ":")
			ifaceFlag := ""
			if strings.TrimSpace(req.InIface) != "" {
				if err := validateIdent(req.InIface, "inIface"); err != nil {
					return "", "", err
				}
				ifaceFlag = " -i " + shellQuote(strings.TrimSpace(req.InIface))
			}
			comment := fmt.Sprintf("webops-docker-%s-%s", portArg, proto)
			var cmds []string
			cmds = append(cmds, ensureDU)
			// Remove any previous WebOps-managed rules for this exact port/proto (safe numeric line delete, no eval)
			cmds = append(cmds, fmt.Sprintf(`(iptables -L DOCKER-USER --line-numbers -n 2>/dev/null | awk -v pat=%s 'index($0, pat) > 0 {print $1}' | sort -rn | while read -r ln; do [ -n "$ln" ] && iptables -D DOCKER-USER "$ln" 2>/dev/null || true; done)`,
				shellQuote(comment+"-")))
			// Insert DROP first (will be pushed below the ACCEPT rules inserted at pos 1)
			cmds = append(cmds, fmt.Sprintf("iptables -I DOCKER-USER 1%s -p %s -m conntrack --ctorigdstport %s --ctstate NEW -m comment --comment %s -j DROP",
				ifaceFlag, proto, portArg, shellQuote(comment+"-deny")))
			// Insert ACCEPT for each allowed CIDR (in reverse so final order matches input)
			for i := len(req.AllowedCIDRs) - 1; i >= 0; i-- {
				cidr := strings.TrimSpace(req.AllowedCIDRs[i])
				if cidr == "" {
					continue
				}
				if err := validateCIDRorIP(cidr); err != nil {
					return "", "", err
				}
				cmds = append(cmds, fmt.Sprintf("iptables -I DOCKER-USER 1%s -s %s -p %s -m conntrack --ctorigdstport %s -m comment --comment %s -j ACCEPT",
					ifaceFlag, shellQuote(cidr), proto, portArg, shellQuote(comment+"-allow")))
			}
			// Always allow established/related return traffic at top
			cmds = append(cmds, "iptables -C DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
			return strings.Join(cmds, " && "), fmt.Sprintf("DOCKER-USER restrict %s/%s", req.Port, proto), nil

		case "install_docker_persist":
			if cur.DockerPersistMode == "system" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					"检测到宿主机已通过系统服务持久化 DOCKER-USER 规则，为避免冲突，WebOps 不再介入",
					"Host already persists DOCKER-USER via system service; WebOps will not override existing config"))
			}
			script := `mkdir -p /etc/webops
iptables-save -t filter | awk '/^:DOCKER-USER/ || /^-A DOCKER-USER /' > /etc/webops/docker-user.rules
cat > /usr/local/sbin/webops-restore-docker-user.sh << 'EOF'
#!/bin/sh
set -e
[ -f /etc/webops/docker-user.rules ] || exit 0
iptables -N DOCKER-USER 2>/dev/null || true
iptables -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -I FORWARD 1 -j DOCKER-USER
iptables -F DOCKER-USER
while IFS= read -r line; do
  case "$line" in
    -A\ DOCKER-USER\ *)
      eval "iptables $line"
      ;;
  esac
done < /etc/webops/docker-user.rules
iptables -C DOCKER-USER -j RETURN 2>/dev/null || iptables -A DOCKER-USER -j RETURN
EOF
chmod 755 /usr/local/sbin/webops-restore-docker-user.sh
cat > /etc/systemd/system/webops-docker-firewall.service << 'EOF'
[Unit]
Description=WebOps DOCKER-USER Firewall Persistence
After=docker.service network-online.target
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/webops-restore-docker-user.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target docker.service
EOF
systemctl daemon-reload && systemctl reenable webops-docker-firewall.service && systemctl restart webops-docker-firewall.service`
			return script, "DOCKER-USER systemd persistence", nil

		case "disable_docker_persist":
			if cur.DockerPersistMode == "system" && !req.ForceOverride {
				return "", "", fmt.Errorf("%s", i18n.L(lang,
					"当前 DOCKER-USER 持久化由系统服务管理，WebOps 不会关闭用户已有系统配置",
					"DOCKER-USER persistence is managed by host system service; WebOps refuses to disable existing system config"))
			}
			script := `if command -v systemctl >/dev/null 2>&1; then systemctl disable --now webops-docker-firewall.service 2>/dev/null || true; fi
rm -f /etc/systemd/system/webops-docker-firewall.service /usr/local/sbin/webops-restore-docker-user.sh /etc/webops/docker-user.rules
if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi`
			return script, "DOCKER-USER disable systemd persistence", nil

		default:
			return "", "", fmt.Errorf("unsupported docker_user action: %s", req.Action)
		}

	case "quick_ban":
		ip := strings.TrimSpace(req.Source)
		if ip == "" {
			return "", "", fmt.Errorf("source IP is required")
		}
		if err := validateCIDRorIP(ip); err != nil {
			return "", "", err
		}
		switch req.Action {
		case "ban_ip":
			if cur.FirewalldActive {
				rr := fmt.Sprintf(`rule family="ipv4" source address="%s" drop`, ip)
				c := fmt.Sprintf("firewall-cmd --add-rich-rule=%s", shellQuote(rr))
				if req.Permanent {
					c += fmt.Sprintf(" && firewall-cmd --permanent --add-rich-rule=%s", shellQuote(rr))
				}
				if cur.DockerRunning {
					c += fmt.Sprintf(" && (iptables -C DOCKER-USER -s %s -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -s %s -m comment --comment 'webops-ban' -j DROP)", shellQuote(ip), shellQuote(ip))
				}
				return c, "Ban IP " + ip, nil
			}
			if cur.PrimaryEngine == "nftables" && cur.NFTablesAvailable {
				ipExpr := "ip saddr " + ip
				if strings.Contains(ip, ":") {
					ipExpr = "ip6 saddr " + ip
				}
				c := fmt.Sprintf("nft add table inet webops && nft add chain inet webops input '{ type filter hook input priority 0; policy accept; }' && nft insert rule inet webops input %s counter drop comment '\"webops-ban\"'", ipExpr)
				if cur.DockerRunning && cur.IPTablesAvailable {
					c += fmt.Sprintf(" && (iptables -C DOCKER-USER -s %s -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -s %s -m comment --comment 'webops-ban' -j DROP)", shellQuote(ip), shellQuote(ip))
				}
				return c, "Ban IP " + ip, nil
			}
			c := fmt.Sprintf("iptables -C INPUT -s %s -j DROP 2>/dev/null || iptables -I INPUT 1 -s %s -m comment --comment 'webops-ban' -j DROP", shellQuote(ip), shellQuote(ip))
			if cur.DockerRunning {
				c += fmt.Sprintf(" && (iptables -C DOCKER-USER -s %s -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -s %s -m comment --comment 'webops-ban' -j DROP)", shellQuote(ip), shellQuote(ip))
			}
			return c, "Ban IP " + ip, nil

		case "unban_ip":
			if cur.FirewalldActive {
				rr := fmt.Sprintf(`rule family="ipv4" source address="%s" drop`, ip)
				c := fmt.Sprintf("firewall-cmd --remove-rich-rule=%s 2>/dev/null || true", shellQuote(rr))
				if req.Permanent {
					c += fmt.Sprintf("; firewall-cmd --permanent --remove-rich-rule=%s 2>/dev/null || true", shellQuote(rr))
				}
				if cur.DockerRunning {
					c += fmt.Sprintf("; iptables -D DOCKER-USER -s %s -m comment --comment 'webops-ban' -j DROP 2>/dev/null || iptables -D DOCKER-USER -s %s -j DROP 2>/dev/null || true", shellQuote(ip), shellQuote(ip))
				}
				return c, "Unban IP " + ip, nil
			}
			c := fmt.Sprintf("iptables -D INPUT -s %s -m comment --comment 'webops-ban' -j DROP 2>/dev/null || iptables -D INPUT -s %s -j DROP 2>/dev/null || true", shellQuote(ip), shellQuote(ip))
			if cur.DockerRunning {
				c += fmt.Sprintf("; iptables -D DOCKER-USER -s %s -m comment --comment 'webops-ban' -j DROP 2>/dev/null || iptables -D DOCKER-USER -s %s -j DROP 2>/dev/null || true", shellQuote(ip), shellQuote(ip))
			}
			return c, "Unban IP " + ip, nil
		}
	}
	return "", "", fmt.Errorf("unsupported firewall plane: %s", req.Plane)
}

func buildIPTablesRuleArgs(req ApplyRequest, sshPort int, chain, lang string) (string, error) {
	proto, err := validateProtocol(req.Protocol, true)
	if err != nil {
		return "", err
	}
	target, err := validateTarget(req.Target)
	if err != nil {
		return "", err
	}
	if err := validateCIDRorIP(req.Source); err != nil {
		return "", err
	}
	if err := validateCIDRorIP(req.Dest); err != nil {
		return "", err
	}

	var args []string
	if strings.TrimSpace(req.InIface) != "" {
		if err := validateIdent(req.InIface, "inIface"); err != nil {
			return "", err
		}
		args = append(args, "-i", shellQuote(strings.TrimSpace(req.InIface)))
	}
	if strings.TrimSpace(req.OutIface) != "" {
		if err := validateIdent(req.OutIface, "outIface"); err != nil {
			return "", err
		}
		args = append(args, "-o", shellQuote(strings.TrimSpace(req.OutIface)))
	}
	if src := strings.TrimSpace(req.Source); src != "" && src != "0.0.0.0/0" {
		args = append(args, "-s", shellQuote(src))
	}
	if dst := strings.TrimSpace(req.Dest); dst != "" && dst != "0.0.0.0/0" {
		args = append(args, "-d", shellQuote(dst))
	}
	if proto != "all" {
		args = append(args, "-p", proto)
	}
	if strings.TrimSpace(req.Port) != "" {
		if proto != "tcp" && proto != "udp" {
			return "", fmt.Errorf("port requires tcp or udp protocol")
		}
		if err := validatePortSpec(req.Port); err != nil {
			return "", err
		}
		// Anti-lockout check when blocking SSH port on INPUT from all sources
		if !req.ForceOverride && chain == "INPUT" && (target == "DROP" || target == "REJECT") &&
			(strings.TrimSpace(req.Source) == "" || strings.TrimSpace(req.Source) == "0.0.0.0/0") &&
			proto == "tcp" && portMatchesSpec(sshPort, req.Port) {
			return "", fmt.Errorf("%s", i18n.L(lang, fmt.Sprintf("防锁死保护：禁止对所有来源封禁当前 SSH 端口 %d/tcp", sshPort), fmt.Sprintf("Anti-lockout guard: refusing to block SSH port %d/tcp for all sources", sshPort)))
		}
		portVal := strings.ReplaceAll(strings.TrimSpace(req.Port), "-", ":")
		if chain == "DOCKER-USER" {
			// Match original pre-DNAT host destination port in DOCKER-USER.
			args = append(args, "-m", "conntrack", "--ctorigdstport", portVal)
		} else {
			args = append(args, "--dport", portVal)
		}
	}
	if st := strings.TrimSpace(req.State); st != "" {
		if err := validateIdent(strings.ReplaceAll(st, ",", "_"), "state"); err != nil {
			return "", err
		}
		if chain == "DOCKER-USER" && strings.TrimSpace(req.Port) != "" {
			args = append(args, "--ctstate", shellQuote(st))
		} else {
			args = append(args, "-m", "conntrack", "--ctstate", shellQuote(st))
		}
	}
	if cmt := strings.TrimSpace(req.Comment); cmt != "" {
		if !safeCommentRe.MatchString(cmt) {
			return "", fmt.Errorf("invalid comment characters")
		}
		args = append(args, "-m", "comment", "--comment", shellQuote(cmt))
	}
	args = append(args, "-j", target)
	return strings.Join(args, " "), nil
}

func validateNFTFamily(fam string) (string, error) {
	fam = strings.ToLower(strings.TrimSpace(fam))
	if fam == "" {
		return "inet", nil
	}
	switch fam {
	case "inet", "ip", "ip6", "arp", "bridge":
		return fam, nil
	}
	return "", fmt.Errorf("invalid nftables family: %s", fam)
}

func buildNFTRuleExpr(req ApplyRequest, fam string, sshPort int, chain, lang string) (string, string, error) {
	proto, err := validateProtocol(req.Protocol, true)
	if err != nil {
		return "", "", err
	}
	verdict := strings.ToLower(strings.TrimSpace(req.Target))
	switch verdict {
	case "accept", "drop", "reject", "return":
	default:
		return "", "", fmt.Errorf("invalid nftables action: %s", req.Target)
	}
	if err := validateCIDRorIP(req.Source); err != nil {
		return "", "", err
	}
	if err := validateCIDRorIP(req.Dest); err != nil {
		return "", "", err
	}

	var parts []string
	if inIface := strings.TrimSpace(req.InIface); inIface != "" {
		if err := validateIdent(inIface, "inIface"); err != nil {
			return "", "", err
		}
		parts = append(parts, fmt.Sprintf(`iifname %s`, shellQuote(`"`+inIface+`"`)))
	}
	if outIface := strings.TrimSpace(req.OutIface); outIface != "" {
		if err := validateIdent(outIface, "outIface"); err != nil {
			return "", "", err
		}
		parts = append(parts, fmt.Sprintf(`oifname %s`, shellQuote(`"`+outIface+`"`)))
	}
	if src := strings.TrimSpace(req.Source); src != "" && src != "0.0.0.0/0" && src != "::/0" {
		ipFamily := "ip"
		if strings.Contains(src, ":") || fam == "ip6" {
			ipFamily = "ip6"
		}
		parts = append(parts, ipFamily+" saddr "+src)
	}
	if dst := strings.TrimSpace(req.Dest); dst != "" && dst != "0.0.0.0/0" && dst != "::/0" {
		ipFamily := "ip"
		if strings.Contains(dst, ":") || fam == "ip6" {
			ipFamily = "ip6"
		}
		parts = append(parts, ipFamily+" daddr "+dst)
	}

	portRaw := strings.TrimSpace(req.Port)
	if portRaw != "" {
		if proto != "tcp" && proto != "udp" {
			return "", "", fmt.Errorf("port requires tcp or udp protocol")
		}
		segs := strings.Split(portRaw, ",")
		cleanSegs := make([]string, 0, len(segs))
		for _, s := range segs {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if err := validatePortSpec(s); err != nil {
				return "", "", err
			}
			s = strings.ReplaceAll(s, ":", "-")
			cleanSegs = append(cleanSegs, s)
		}
		if len(cleanSegs) == 0 {
			return "", "", fmt.Errorf("invalid port specification")
		}
		// Anti-lockout guard when blocking SSH port on input from all sources
		if !req.ForceOverride && strings.EqualFold(chain, "input") && (verdict == "drop" || verdict == "reject") &&
			(strings.TrimSpace(req.Source) == "" || strings.TrimSpace(req.Source) == "0.0.0.0/0") &&
			proto == "tcp" && portMatchesSpec(sshPort, strings.Join(cleanSegs, ",")) {
			return "", "", fmt.Errorf("%s", i18n.L(lang,
				fmt.Sprintf("防锁死保护：禁止对所有来源封禁当前 SSH 端口 %d/tcp", sshPort),
				fmt.Sprintf("Anti-lockout guard: refusing to block SSH port %d/tcp for all sources", sshPort)))
		}
		if len(cleanSegs) == 1 {
			parts = append(parts, fmt.Sprintf("%s dport %s", proto, cleanSegs[0]))
		} else {
			parts = append(parts, fmt.Sprintf("%s dport '{ %s }'", proto, strings.Join(cleanSegs, ", ")))
		}
	} else if proto == "icmp" {
		parts = append(parts, "ip protocol icmp")
	} else if proto == "tcp" || proto == "udp" {
		parts = append(parts, "meta l4proto "+proto)
	}

	parts = append(parts, "counter", verdict)
	if cmt := strings.TrimSpace(req.Comment); cmt != "" {
		if !safeCommentRe.MatchString(cmt) {
			return "", "", fmt.Errorf("invalid comment characters")
		}
		parts = append(parts, "comment", shellQuote(`"`+cmt+`"`))
	}
	return strings.Join(parts, " "), verdict, nil
}

func (m *Manager) executeWithCommitConfirm(
	ctx context.Context,
	host *model.Host,
	curState *model.FirewallState,
	applyCmd string,
	confirmTimeoutSec int,
	targetSnapshotID string, // non-empty when switching to an existing version (reuses it, never creates a duplicate)
	label, note, source, username, lang string,
	useSudo bool,
) (*ApplyResult, error) {
	if confirmTimeoutSec < 0 {
		confirmTimeoutSec = 0
	}
	if confirmTimeoutSec > 300 {
		confirmTimeoutSec = 300
	}

	var script string
	var token string
	var remoteDir string

	if confirmTimeoutSec > 0 {
		token = uuid.NewString()[:12]
		remoteDir = "/tmp/.webops-fw-" + token
		hasManagedIPT := curState.DockerRunning || curState.K8sDetected || HasManagedIPTablesChains(curState.IPTablesChains)
		// Backup current user-policy state on host, arm background auto-rollback watchdog, then apply change
		backupCmd := "iptables-save > \"$DIR/iptables.bak\" 2>/dev/null || true"
		restoreCmd := "if [ -s \"$DIR/iptables.bak\" ]; then iptables-restore < \"$DIR/iptables.bak\" 2>/dev/null || true; fi"
		if curState.FirewalldActive {
			// On firewalld hosts, reload reverts runtime zone edits; only restore DOCKER-USER without touching Docker nat/DOCKER chains
			duRestore := []string{
				"firewall-cmd --reload 2>/dev/null || true",
			}
			if curState.DockerRunning || len(curState.DockerUserRules) > 0 {
				duRestore = append(duRestore,
					"iptables -t filter -N DOCKER-USER 2>/dev/null || true",
					"(iptables -t filter -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -t filter -I FORWARD 1 -j DOCKER-USER)",
					"iptables -t filter -F DOCKER-USER",
				)
				for _, r := range curState.DockerUserRules {
					if spec := strings.TrimSpace(r.RawSpec); spec != "" {
						duRestore = append(duRestore, "iptables -t filter -A DOCKER-USER "+spec)
					}
				}
				duRestore = append(duRestore, "(iptables -t filter -C DOCKER-USER -j RETURN 2>/dev/null || iptables -t filter -A DOCKER-USER -j RETURN)")
			}
			backupCmd = ":"
			restoreCmd = strings.Join(duRestore, "\n  ")
		} else if curState.PrimaryEngine == "nftables" && curState.NFTablesAvailable {
			if hasManagedIPT {
				safeBak := BuildSafeNFTUserTableRestore(curState.RawNFTablesRuleset, curState.NFTablesTables)
				var nftRbParts []string
				if safeBak != "" {
					b64 := base64.StdEncoding.EncodeToString([]byte(safeBak + "\n"))
					backupCmd = fmt.Sprintf("printf '%%s' %s | base64 -d > \"$DIR/nft.bak\"", shellQuote(b64))
					nftRbParts = append(nftRbParts, "if [ -s \"$DIR/nft.bak\" ]; then nft -f \"$DIR/nft.bak\" 2>/dev/null || true; fi")
				} else {
					backupCmd = ":"
				}
				if curState.DockerRunning || len(curState.DockerUserRules) > 0 {
					nftRbParts = append(nftRbParts,
						"iptables -t filter -N DOCKER-USER 2>/dev/null || true",
						"(iptables -t filter -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -t filter -I FORWARD 1 -j DOCKER-USER)",
						"iptables -t filter -F DOCKER-USER",
					)
					for _, r := range curState.DockerUserRules {
						if spec := strings.TrimSpace(r.RawSpec); spec != "" {
							nftRbParts = append(nftRbParts, "iptables -t filter -A DOCKER-USER "+spec)
						}
					}
					nftRbParts = append(nftRbParts, "(iptables -t filter -C DOCKER-USER -j RETURN 2>/dev/null || iptables -t filter -A DOCKER-USER -j RETURN)")
				}
				if len(nftRbParts) > 0 {
					restoreCmd = strings.Join(nftRbParts, "\n  ")
				}
			} else {
				backupCmd = "printf 'flush ruleset\\n' > \"$DIR/nft.bak\" && nft -s list ruleset >> \"$DIR/nft.bak\" 2>/dev/null || true"
				restoreCmd = "if [ -s \"$DIR/nft.bak\" ]; then nft -f \"$DIR/nft.bak\" 2>/dev/null || true; fi"
			}
		} else if hasManagedIPT && curState.RawIPTablesSave != "" {
			// Docker/K8s-safe iptables rollback: restore only user-managed chains (INPUT, OUTPUT, DOCKER-USER, custom & manual nat)
			// so containers started during the 60s confirmation window are never disrupted.
			safeIPTRestore := BuildSafeIPTablesUserRestore(curState.RawIPTablesSave, curState.IPTablesChains, curState.DockerUserRules, curState.DockerRunning)
			if len(safeIPTRestore) > 0 {
				b64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(safeIPTRestore, "\n") + "\n"))
				backupCmd = fmt.Sprintf("printf '%%s' %s | base64 -d > \"$DIR/ipt-restore.sh\" && chmod 700 \"$DIR/ipt-restore.sh\"", shellQuote(b64))
				restoreCmd = "if [ -x \"$DIR/ipt-restore.sh\" ]; then sh \"$DIR/ipt-restore.sh\" 2>/dev/null || true; fi"
			}
		}
		script = fmt.Sprintf(`set -e
DIR=%s
umask 077
mkdir -p "$DIR"
%s
touch "$DIR/pending"
cat > "$DIR/rollback.sh" << 'WEBOPS_RB_EOF'
#!/bin/sh
DIR=%s
if [ -f "$DIR/pending" ]; then
  %s
  rm -rf "$DIR"
fi
WEBOPS_RB_EOF
chmod 700 "$DIR/rollback.sh"
nohup sh -c "sleep %d && '$DIR/rollback.sh'" >/dev/null 2>&1 </dev/null &
%s
echo "__WEBOPS_APPLIED__"`,
			shellQuote(remoteDir), backupCmd, shellQuote(remoteDir), restoreCmd, confirmTimeoutSec, applyCmd)
	} else {
		script = "set -e\n" + applyCmd + "\necho \"__WEBOPS_APPLIED__\""
	}

	ectx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	stdout, stderr, exitCode, err := m.sshMgr.ExecOutputWithSudo(ectx, host, script, useSudo)
	if err != nil || exitCode != 0 {
		return nil, fmt.Errorf("apply firewall rule failed (exit %d): %s %s", exitCode, strings.TrimSpace(stderr), strings.TrimSpace(stdout))
	}

	// Re-inspect live state to verify SSH still works
	newState, err := m.InspectFirewall(ctx, host, lang, useSudo)
	if err != nil {
		return nil, fmt.Errorf("post-apply verification failed: %w", err)
	}

	// When Commit-Confirm is enabled, defer persisting a new snapshot (or moving active pointer)
	// until ConfirmPending so rollback/timeout never leaves ghost or duplicate snapshots.
	if confirmTimeoutSec > 0 {
		expires := time.Now().UTC().Add(time.Duration(confirmTimeoutSec) * time.Second)
		m.mu.Lock()
		m.pending[host.ID] = &pendingConfirmJob{
			HostID:           host.ID,
			Token:            token,
			TargetSnapshotID: targetSnapshotID,
			Label:            label,
			Note:             note,
			Source:           source,
			Username:         username,
			RemoteDir:        remoteDir,
			Engine:           newState.PrimaryEngine,
			UseSudo:          useSudo,
			ExpiresAt:        expires,
		}
		m.mu.Unlock()
		pendingState := &model.PendingConfirmState{
			Token:       token,
			SnapshotID:  targetSnapshotID,
			ExpiresAt:   expires,
			SecondsLeft: confirmTimeoutSec,
		}
		newState.PendingConfirm = pendingState
		newState.Drifted = false
		var targetSnap *model.FirewallSnapshot
		if targetSnapshotID != "" {
			targetSnap, _ = m.store.GetFirewallSnapshot(targetSnapshotID)
		}
		return &ApplyResult{
			State:          newState,
			Snapshot:       targetSnap,
			PendingConfirm: pendingState,
			Output:         strings.TrimSpace(stdout),
		}, nil
	}

	// Immediate mode (confirmTimeoutSec == 0):
	m.syncWebOpsPersistenceIfInstalled(ctx, host, newState, useSudo)
	var snap *model.FirewallSnapshot
	if targetSnapshotID != "" {
		// Switching to an existing version: move ACTIVE pointer directly without creating a duplicate copy!
		if err := m.store.SetActiveFirewallSnapshot(host.ID, targetSnapshotID); err != nil {
			return nil, err
		}
		snap, _ = m.store.GetFirewallSnapshot(targetSnapshotID)
		if snap != nil {
			newState.ActiveVersion = snap.Version
			newState.ActiveSnapshotID = snap.ID
		}
		newState.Drifted = false
	} else {
		// New rule mutation: skip creating a duplicate if effective config did not change
		if activeSnap, aerr := m.store.GetActiveFirewallSnapshot(host.ID); aerr == nil && activeSnap != nil {
			activeHash := activeSnap.ConfigHash
			if activeSnap.RawBackup != "" {
				activeHash = ComputeConfigHash(activeSnap.RawBackup)
			}
			if activeHash == newState.ConfigHash {
				snap = activeSnap
				newState.ActiveVersion = activeSnap.Version
				newState.ActiveSnapshotID = activeSnap.ID
				newState.Drifted = false
			}
		}
		if snap == nil {
			snap = m.buildSnapshotRecord(host.ID, newState, combineRawBackup(newState), label, note, source, username, true)
			if err := m.store.CreateFirewallSnapshot(snap); err != nil {
				return nil, err
			}
			newState.ActiveVersion = snap.Version
			newState.ActiveSnapshotID = snap.ID
			newState.Drifted = false
		}
	}

	return &ApplyResult{
		State:          newState,
		Snapshot:       snap,
		PendingConfirm: nil,
		Output:         strings.TrimSpace(stdout),
	}, nil
}

// ConfirmPending disarms the remote Commit-Confirm rollback timer and commits the active version
// (either moving the active pointer to TargetSnapshotID on version switch, or creating a new snapshot on rule edit).
func (m *Manager) ConfirmPending(ctx context.Context, host *model.Host, token, lang string, useSudoOverride *bool) (*model.FirewallState, error) {
	m.mu.Lock()
	job, ok := m.pending[host.ID]
	if ok && token != "" && job.Token != token {
		m.mu.Unlock()
		return nil, fmt.Errorf("confirm token mismatch")
	}
	if ok {
		delete(m.pending, host.ID)
	}
	m.mu.Unlock()

	if !ok {
		return nil, fmt.Errorf("%s", i18n.L(lang, "没有待确认的防火墙变更或已超时回滚", "No pending firewall change to confirm or already rolled back"))
	}

	useSudo := resolveUseSudo(useSudoOverride, job.UseSudo)
	// Remove remote pending marker
	cmd := fmt.Sprintf(`rm -rf %s`, shellQuote(job.RemoteDir))
	_, _, _, _ = m.sshMgr.ExecOutputWithSudo(ctx, host, cmd, useSudo)

	if job.TargetSnapshotID != "" {
		// Version switch confirmed: simply move ACTIVE pointer to the chosen snapshot (no duplicate copy!)
		_ = m.store.SetActiveFirewallSnapshot(host.ID, job.TargetSnapshotID)
		st, err := m.InspectFirewall(ctx, host, lang, useSudo)
		if err != nil {
			return nil, err
		}
		m.syncWebOpsPersistenceIfInstalled(ctx, host, st, useSudo)
		st.Drifted = false
		return st, nil
	}

	// Rule edit confirmed: inspect live state and commit a new snapshot (skip if effective hash unchanged)
	st, err := m.InspectFirewall(ctx, host, lang, useSudo)
	if err != nil {
		return nil, err
	}
	m.syncWebOpsPersistenceIfInstalled(ctx, host, st, useSudo)
	if activeSnap, aerr := m.store.GetActiveFirewallSnapshot(host.ID); aerr == nil && activeSnap != nil {
		activeHash := activeSnap.ConfigHash
		if activeSnap.RawBackup != "" {
			activeHash = ComputeConfigHash(activeSnap.RawBackup)
		}
		if activeHash == st.ConfigHash {
			st.ActiveVersion = activeSnap.Version
			st.ActiveSnapshotID = activeSnap.ID
			st.Drifted = false
			return st, nil
		}
	}
	snap := m.buildSnapshotRecord(host.ID, st, combineRawBackup(st), job.Label, job.Note, job.Source, job.Username, true)
	if cerr := m.store.CreateFirewallSnapshot(snap); cerr == nil {
		st.ActiveVersion = snap.Version
		st.ActiveSnapshotID = snap.ID
		st.Drifted = false
	}
	return st, nil
}

// syncWebOpsPersistenceIfInstalled refreshes ONLY WebOps's own systemd persistence files
// (/etc/webops/docker-user.rules and /etc/webops/iptables-user.sh) when the user has
// explicitly opted into WebOps-managed persistence units. It never modifies OS/user configs
// such as /etc/iptables/rules.v4, /etc/sysconfig/iptables, /etc/nftables.conf, or firewalld XMLs.
func (m *Manager) syncWebOpsPersistenceIfInstalled(ctx context.Context, host *model.Host, state *model.FirewallState, useSudo bool) {
	if state == nil || m.sshMgr == nil {
		return
	}
	var cmds []string
	if state.DockerPersistMode == "webops" {
		cmds = append(cmds, `if [ -f /etc/systemd/system/webops-docker-firewall.service ]; then
  mkdir -p /etc/webops
  iptables-save -t filter | awk '/^:DOCKER-USER/ || /^-A DOCKER-USER /' > /etc/webops/docker-user.rules 2>/dev/null || true
fi`)
	}
	if state.IPTablesPersistMode == "webops" && strings.TrimSpace(state.RawIPTablesSave) != "" {
		safeLines := BuildSafeIPTablesUserRestore(state.RawIPTablesSave, state.IPTablesChains, state.DockerUserRules, state.DockerRunning)
		if len(safeLines) > 0 {
			body := "#!/bin/sh\nset -e\n" + strings.Join(safeLines, "\n") + "\n"
			b64 := base64.StdEncoding.EncodeToString([]byte(body))
			cmds = append(cmds, fmt.Sprintf(`if [ -f /etc/systemd/system/webops-iptables-firewall.service ]; then
  mkdir -p /etc/webops
  printf '%%s' %s | base64 -d > /etc/webops/iptables-user.sh
  chmod 755 /etc/webops/iptables-user.sh
fi`, shellQuote(b64)))
		}
	}
	if state.NFTablesPersistMode == "webops" {
		hasManagedNFT := state.DockerRunning || state.K8sDetected || state.FirewalldActive || HasManagedIPTablesChains(state.IPTablesChains)
		if !hasManagedNFT {
			for _, t := range state.NFTablesTables {
				if t.ManagedBy != "" {
					hasManagedNFT = true
					break
				}
			}
		}
		if hasManagedNFT {
			if safeNFT := BuildSafeNFTUserTableRestore(state.RawNFTablesRuleset, state.NFTablesTables); strings.TrimSpace(safeNFT) != "" {
				b64 := base64.StdEncoding.EncodeToString([]byte("#!/usr/sbin/nft -f\n# webops-managed-nftables-persist\n" + safeNFT + "\n"))
				cmds = append(cmds, fmt.Sprintf(`if [ -f /etc/nftables.conf ] && grep -q 'webops-managed-nftables-persist' /etc/nftables.conf 2>/dev/null; then
  printf '%%s' %s | base64 -d > /etc/nftables.conf
fi`, shellQuote(b64)))
			}
		} else {
			cmds = append(cmds, `if [ -f /etc/nftables.conf ] && grep -q 'webops-managed-nftables-persist' /etc/nftables.conf 2>/dev/null; then
  printf '#!/usr/sbin/nft -f\n# webops-managed-nftables-persist\nflush ruleset\n' > /etc/nftables.conf
  nft list ruleset >> /etc/nftables.conf 2>/dev/null || true
fi`)
		}
	}
	if len(cmds) == 0 {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _, _, _ = m.sshMgr.ExecOutputWithSudo(sctx, host, strings.Join(cmds, "\n"), useSudo)
}

// RollbackPending immediately triggers the remote backup rollback and clears the pending change.
func (m *Manager) RollbackPending(ctx context.Context, host *model.Host, token, lang string, useSudoOverride *bool) (*model.FirewallState, error) {
	m.mu.Lock()
	job, ok := m.pending[host.ID]
	if ok && token != "" && job.Token != token {
		m.mu.Unlock()
		return nil, fmt.Errorf("rollback token mismatch")
	}
	if ok {
		delete(m.pending, host.ID)
	}
	m.mu.Unlock()

	if !ok {
		return nil, fmt.Errorf("%s", i18n.L(lang, "没有待回滚的变更", "No pending change to roll back"))
	}
	useSudo := resolveUseSudo(useSudoOverride, job.UseSudo)
	cmd := fmt.Sprintf(`if [ -x %s/rollback.sh ]; then %s/rollback.sh; fi`, shellQuote(job.RemoteDir), shellQuote(job.RemoteDir))
	_, stderr, exitCode, err := m.sshMgr.ExecOutputWithSudo(ctx, host, cmd, useSudo)
	if err != nil || exitCode != 0 {
		return nil, fmt.Errorf("rollback failed: %v %s", err, strings.TrimSpace(stderr))
	}
	return m.InspectFirewall(ctx, host, lang, useSudo)
}

// SwitchVersion restores a previously saved FirewallSnapshot (with optional Commit-Confirm).
func (m *Manager) SwitchVersion(ctx context.Context, host *model.Host, snapshotID string, confirmTimeoutSec int, username, lang string, useSudo bool) (*ApplyResult, error) {
	snap, err := m.store.GetFirewallSnapshot(snapshotID)
	if err != nil || snap.HostID != host.ID {
		return nil, fmt.Errorf("%s", i18n.L(lang, "目标版本快照不存在", "Target firewall snapshot not found"))
	}
	curState, err := m.InspectFirewall(ctx, host, lang, useSudo)
	if err != nil {
		return nil, err
	}

	var payload snapshotPayload
	_ = json.Unmarshal([]byte(snap.ParsedJSON), &payload)

	var restoreCmds []string
	// Restore firewalld zones if firewalld is active and snapshot contains zones
	if curState.FirewalldActive && len(payload.Zones) > 0 {
		curZoneMap := make(map[string]model.FirewalldZone)
		for _, z := range curState.Zones {
			curZoneMap[z.Name] = z
		}
		for _, targetZone := range payload.Zones {
			curZ, exists := curZoneMap[targetZone.Name]
			if !exists {
				continue
			}
			// Sync ports
			curPorts := sliceToSet(curZ.Ports)
			tgtPorts := sliceToSet(targetZone.Ports)
			for p := range tgtPorts {
				if !curPorts[p] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --add-port=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(p)))
				}
			}
			for p := range curPorts {
				if !tgtPorts[p] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --remove-port=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(p)))
				}
			}
			// Sync services
			curSvcs := sliceToSet(curZ.Services)
			tgtSvcs := sliceToSet(targetZone.Services)
			for s := range tgtSvcs {
				if !curSvcs[s] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --add-service=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(s)))
				}
			}
			for s := range curSvcs {
				if !tgtSvcs[s] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --remove-service=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(s)))
				}
			}
			// Sync rich rules
			curRich := sliceToSet(curZ.RichRules)
			tgtRich := sliceToSet(targetZone.RichRules)
			for rr := range tgtRich {
				if !curRich[rr] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --add-rich-rule=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(rr)))
				}
			}
			for rr := range curRich {
				if !tgtRich[rr] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --remove-rich-rule=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(rr)))
				}
			}
			// Sync sources
			curSrcs := sliceToSet(curZ.Sources)
			tgtSrcs := sliceToSet(targetZone.Sources)
			for src := range tgtSrcs {
				if !curSrcs[src] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --add-source=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(src)))
				}
			}
			for src := range curSrcs {
				if !tgtSrcs[src] {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --remove-source=%s 2>/dev/null || true", shellQuote(targetZone.Name), shellQuote(src)))
				}
			}
			if targetZone.Masquerade != curZ.Masquerade {
				if targetZone.Masquerade {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --add-masquerade 2>/dev/null || true", shellQuote(targetZone.Name)))
				} else {
					restoreCmds = append(restoreCmds, fmt.Sprintf("firewall-cmd --zone=%s --remove-masquerade 2>/dev/null || true", shellQuote(targetZone.Name)))
				}
			}
		}
	}

	// Restore native nftables per editable user table (never flushing Docker/K8s/firewalld tables)
	if !curState.FirewalldActive && curState.PrimaryEngine == "nftables" && curState.NFTablesAvailable && strings.TrimSpace(payload.NFTablesRaw) != "" {
		safeNFT := BuildSafeNFTUserTableRestore(payload.NFTablesRaw, curState.NFTablesTables)
		if safeNFT != "" {
			b64 := base64.StdEncoding.EncodeToString([]byte(safeNFT + "\n"))
			restoreCmds = append(restoreCmds, fmt.Sprintf("printf '%%s' %s | base64 -d | nft -f -", shellQuote(b64)))
		}
		if curState.DockerRunning && (len(payload.DockerUser) > 0 || len(curState.DockerUserRules) > 0) {
			restoreCmds = append(restoreCmds, "iptables -N DOCKER-USER 2>/dev/null || true", "(iptables -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -I FORWARD 1 -j DOCKER-USER)", "iptables -F DOCKER-USER")
			for _, r := range payload.DockerUser {
				if strings.TrimSpace(r.RawSpec) != "" {
					restoreCmds = append(restoreCmds, "iptables -A DOCKER-USER "+r.RawSpec)
				}
			}
			restoreCmds = append(restoreCmds, "(iptables -C DOCKER-USER -j RETURN 2>/dev/null || iptables -A DOCKER-USER -j RETURN)")
		}
	} else if !curState.FirewalldActive && strings.TrimSpace(payload.IPTablesRaw) != "" {
		// Always restore via lossless user-policy-plane builder (handles INPUT, OUTPUT, DOCKER-USER,
		// custom user chains, and non-Docker manual nat/FORWARD rules without ever wiping Docker/K8s chains).
		restoreCmds = append(restoreCmds, BuildSafeIPTablesUserRestore(payload.IPTablesRaw, curState.IPTablesChains, payload.DockerUser, curState.DockerRunning)...)
	} else if curState.DockerRunning && (len(payload.DockerUser) > 0 || len(curState.DockerUserRules) > 0) {
		restoreCmds = append(restoreCmds, "iptables -N DOCKER-USER 2>/dev/null || true", "(iptables -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -I FORWARD 1 -j DOCKER-USER)", "iptables -F DOCKER-USER")
		for _, r := range payload.DockerUser {
			if strings.TrimSpace(r.RawSpec) != "" {
				restoreCmds = append(restoreCmds, "iptables -A DOCKER-USER "+r.RawSpec)
			}
		}
		restoreCmds = append(restoreCmds, "(iptables -C DOCKER-USER -j RETURN 2>/dev/null || iptables -A DOCKER-USER -j RETURN)")
	}

	if len(restoreCmds) == 0 {
		// Nothing differed on wire; just mark snapshot active
		_ = m.store.SetActiveFirewallSnapshot(host.ID, snap.ID)
		st, _ := m.InspectFirewall(ctx, host, lang, useSudo)
		return &ApplyResult{State: st, Snapshot: snap}, nil
	}

	label := fmt.Sprintf(i18n.L(lang, "切换至 v%d (%s)", "Switched to v%d (%s)"), snap.Version, snap.Label)
	return m.executeWithCommitConfirm(ctx, host, curState, strings.Join(restoreCmds, "\n"), confirmTimeoutSec, snap.ID, label, snap.Note, "rollback", username, lang, useSudo)
}

func sliceToSet(in []string) map[string]bool {
	m := make(map[string]bool, len(in))
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			m[strings.TrimSpace(s)] = true
		}
	}
	return m
}

// RunConnectivityMatrix tests N x N TCP port reachability across a list of hosts concurrently.
func (m *Manager) RunConnectivityMatrix(ctx context.Context, hosts []*model.Host, port int) (*model.ConnectivityMatrixResult, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port")
	}
	cells := make([]model.ConnectivityCell, 0, len(hosts)*len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)

	for _, src := range hosts {
		src := src
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// Probe all target hosts in a single SSH session from `src`
			var script strings.Builder
			for _, dst := range hosts {
				if dst.ID == src.ID {
					continue
				}
				// Safe pure-POSIX / python3 / bash TCP check with ms timing
				script.WriteString(fmt.Sprintf(`t0=$(date +%%s%%3N 2>/dev/null || date +%%s000)
if command -v python3 >/dev/null 2>&1; then
  out=$(python3 -c 'import socket,time,sys; s=socket.socket(); s.settimeout(2.5); t=time.time();
try: s.connect((sys.argv[1], int(sys.argv[2]))); print("OK %%.1f" %% ((time.time()-t)*1000))
except Exception as e: print("ERR", str(e))
finally: s.close()' %s %d 2>&1)
elif command -v nc >/dev/null 2>&1; then
  if nc -z -w 2 %s %d >/dev/null 2>&1; then
    t1=$(date +%%s%%3N 2>/dev/null || date +%%s000)
    out="OK $((t1 - t0))"
  else
    out="ERR connection refused or timed out"
  fi
else
  if timeout 2 sh -c "exec 3<>/dev/tcp/%s/%d" 2>/dev/null; then
    out="OK 1"
  else
    out="ERR unreachable"
  fi
fi
printf 'CELL\t%s\t%%s\n' "$out"
`, shellQuote(dst.Host), port, shellQuote(dst.Host), port, dst.Host, port, dst.ID))
			}

			stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(ctx, src, script.String(), false)
			parsed := make(map[string]struct {
				ok  bool
				ms  float64
				err string
			})
			if err == nil {
				for _, line := range strings.Split(stdout, "\n") {
					if !strings.HasPrefix(line, "CELL\t") {
						continue
					}
					parts := strings.SplitN(line, "\t", 3)
					if len(parts) < 3 {
						continue
					}
					tid := parts[1]
					res := strings.TrimSpace(parts[2])
					if strings.HasPrefix(res, "OK ") {
						ms, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(res, "OK ")), 64)
						parsed[tid] = struct {
							ok  bool
							ms  float64
							err string
						}{ok: true, ms: ms}
					} else {
						parsed[tid] = struct {
							ok  bool
							ms  float64
							err string
						}{ok: false, err: strings.TrimSpace(strings.TrimPrefix(res, "ERR"))}
					}
				}
			}

			mu.Lock()
			for _, dst := range hosts {
				if dst.ID == src.ID {
					cells = append(cells, model.ConnectivityCell{
						FromHostID:   src.ID,
						FromHostName: src.Name,
						ToHostID:     dst.ID,
						ToHostName:   dst.Name,
						ToAddr:       dst.Host,
						Port:         port,
						Reachable:    true,
						LatencyMs:    0,
					})
					continue
				}
				c := model.ConnectivityCell{
					FromHostID:   src.ID,
					FromHostName: src.Name,
					ToHostID:     dst.ID,
					ToHostName:   dst.Name,
					ToAddr:       dst.Host,
					Port:         port,
				}
				if err != nil {
					c.Error = fmt.Sprintf("SSH to %s failed: %v %s", src.Name, err, strings.TrimSpace(stderr))
				} else if r, ok := parsed[dst.ID]; ok {
					c.Reachable = r.ok
					c.LatencyMs = r.ms
					c.Error = r.err
				} else {
					c.Error = "no probe result"
				}
				cells = append(cells, c)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	return &model.ConnectivityMatrixResult{
		Port:  port,
		Cells: cells,
	}, nil
}
