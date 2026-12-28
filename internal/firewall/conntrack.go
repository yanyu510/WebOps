package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/i18n"
	"webops/internal/model"
)

const conntrackMaxScanLines = 6000

var (
	conntrackMarkRe   = regexp.MustCompile(`^(0x[0-9a-fA-F]{1,8}|[0-9]{1,10})(/(0x[0-9a-fA-F]{1,8}|[0-9]{1,10}))?$`)
	validCTProtocols  = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmpv6": true, "sctp": true, "dccp": true, "udplite": true, "gre": true}
	portCTProtocols   = map[string]bool{"tcp": true, "udp": true, "sctp": true, "dccp": true, "udplite": true}
	validTCPStates    = map[string]bool{"NONE": true, "SYN_SENT": true, "SYN_RECV": true, "ESTABLISHED": true, "FIN_WAIT": true, "CLOSE_WAIT": true, "LAST_ACK": true, "TIME_WAIT": true, "CLOSE": true}
	staleTCPStates    = map[string]bool{"SYN_SENT": true, "SYN_RECV": true, "CLOSE": true, "CLOSE_WAIT": true, "FIN_WAIT": true, "LAST_ACK": true}
	validCTStatusBits = map[string]bool{"ASSURED": true, "SEEN_REPLY": true, "UNSET": true, "EXPECTED": true, "FIXED_TIMEOUT": true, "OFFLOAD": true}
)

const dockerConntrackProbeScript = `
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
run_t() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 8 "$@"
  else
    "$@"
  fi
}

echo "===WEBOPS_CT_META==="
OS_NAME=$(uname -s 2>/dev/null || echo Linux)
echo "OS=$OS_NAME"
if [ "$OS_NAME" != "Linux" ]; then
  exit 0
fi

if command -v conntrack >/dev/null 2>&1; then
  echo "CT_TOOL=1"
else
  echo "CT_TOOL=0"
fi

CT_CNT=""
if [ -r /proc/sys/net/netfilter/nf_conntrack_count ]; then
  CT_CNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || true)
elif command -v conntrack >/dev/null 2>&1; then
  CT_CNT=$(run_t conntrack -C 2>/dev/null || true)
fi
CT_MAX=""
if [ -r /proc/sys/net/netfilter/nf_conntrack_max ]; then
  CT_MAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true)
fi
echo "CT_COUNT=$CT_CNT"
echo "CT_MAX=$CT_MAX"

DK_ON=0
if command -v docker >/dev/null 2>&1 && ( [ -S /var/run/docker.sock ] || run_t systemctl is-active --quiet docker 2>/dev/null ); then
  if run_t docker info >/dev/null 2>&1; then
    DK_ON=1
  fi
fi
echo "DOCKER_RUNNING=$DK_ON"

echo "===WEBOPS_CT_DOCKER_NETS==="
if [ "$DK_ON" = "1" ]; then
  NET_IDS=$(run_t docker network ls -q 2>/dev/null || true)
  if [ -n "$NET_IDS" ]; then
    run_t docker network inspect $NET_IDS --format '{{.Name}}	{{.Driver}}	{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}},{{end}}	{{range $cid, $c := .Containers}}{{$cid}}|{{$c.Name}}|{{$c.IPv4Address}}|{{$c.IPv6Address}},{{end}}' 2>/dev/null || true
  fi
fi

echo "===WEBOPS_CT_DOCKER_PS==="
if [ "$DK_ON" = "1" ]; then
  run_t docker ps --format '{{.ID}}	{{.Names}}	{{.Image}}	{{.Ports}}	{{.Status}}' 2>/dev/null || true
fi

echo "===WEBOPS_CT_ENTRIES==="
if command -v conntrack >/dev/null 2>&1; then
  CT_ERR=$(mktemp 2>/dev/null || echo "/tmp/.webops_ct_err_$$")
  OUT=$(run_t conntrack -L -o extended,id 2>"$CT_ERR" | head -n 6001)
  if [ -z "$OUT" ] && grep -qiE "invalid|unknown|illegal|usage|option" "$CT_ERR" 2>/dev/null; then
    OUT=$(run_t conntrack -L 2>"$CT_ERR" | head -n 6001)
  fi
  if [ -z "$OUT" ] && grep -qiE "operation not permitted|permission denied|must be root" "$CT_ERR" 2>/dev/null; then
    if [ -r /proc/net/nf_conntrack ]; then
      echo "SRC=proc_nf_conntrack"
      head -n 6001 /proc/net/nf_conntrack 2>/dev/null || true
    else
      echo "SRC=conntrack"
    fi
  else
    echo "SRC=conntrack"
    if [ -n "$OUT" ]; then
      printf '%s\n' "$OUT"
    fi
  fi
  echo "===WEBOPS_CT_ERR==="
  head -n 10 "$CT_ERR" 2>/dev/null || true
  rm -f "$CT_ERR"
elif [ -r /proc/net/nf_conntrack ]; then
  echo "SRC=proc_nf_conntrack"
  head -n 6001 /proc/net/nf_conntrack 2>/dev/null || true
elif [ -r /proc/net/ip_conntrack ]; then
  echo "SRC=proc_nf_conntrack"
  head -n 6001 /proc/net/ip_conntrack 2>/dev/null || true
else
  echo "SRC=unavailable"
fi
`

type ctNethelperResp struct {
	OK        bool     `json:"ok"`
	Lines     []string `json:"lines,omitempty"`
	Count     int      `json:"count,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	Deleted   int      `json:"deleted,omitempty"`
	Updated   int      `json:"updated,omitempty"`
	Failed    int      `json:"failed,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func (m *Manager) runConntrackNethelper(ctx context.Context, host *model.Host, payload any, useSudo bool) (*ctNethelperResp, bool, error) {
	if m.helperRunner == nil {
		return nil, false, nil
	}
	out, used, err := m.helperRunner.ExecHelperJSONWithSudo(ctx, host, "conntrack", payload, useSudo)
	if !used {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	var resp ctNethelperResp
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); jerr != nil {
		return nil, true, fmt.Errorf("parse nethelper conntrack response: %w", jerr)
	}
	if resp.Error != "" {
		return &resp, true, fmt.Errorf("%s", resp.Error)
	}
	return &resp, true, nil
}

// InspectDockerConntrack collects Linux netfilter conntrack records enriched with Docker networks,
// running container IPs, NAT mapping paths, and zombie/stale record diagnostics.
// When the host lacks the `conntrack` CLI (or `/proc/net/nf_conntrack`), it seamlessly falls back
// to the embedded pure-Go `webops-nethelper conntrack` ctnetlink engine over AF_NETLINK.
func (m *Manager) InspectDockerConntrack(ctx context.Context, host *model.Host, dockerOnly bool, lang string, useSudo bool) (*model.ConntrackListResult, error) {
	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, dockerConntrackProbeScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe conntrack failed: %v (%s)", err, strings.TrimSpace(stderr))
	}

	sec := splitSections(stdout)
	res := BuildConntrackListResult(host.ID, sec, dockerOnly, lang, useSudo, host.Username)

	// Zero-dependency ctnetlink upgrade/fallback when `conntrack` CLI is absent or unreadable on Linux
	if strings.EqualFold(res.OS, "Linux") && m.helperRunner != nil && (!res.ToolAvailable || res.Source == "unavailable") {
		hresp, used, herr := m.runConntrackNethelper(pctx, host, map[string]any{
			"action":     "dump",
			"maxEntries": conntrackMaxScanLines,
		}, useSudo)
		if used && herr == nil && hresp != nil && hresp.OK {
			var sb strings.Builder
			sb.WriteString("SRC=netlink_helper\n")
			for _, ln := range hresp.Lines {
				sb.WriteString(ln)
				sb.WriteByte('\n')
			}
			sec["WEBOPS_CT_ENTRIES"] = sb.String()
			sec["WEBOPS_CT_ERR"] = ""
			sec["WEBOPS_CT_META"] = strings.TrimSpace(sec["WEBOPS_CT_META"]) + "\nCT_TOOL=1\n"
			res = BuildConntrackListResult(host.ID, sec, dockerOnly, lang, useSudo, host.Username)
			if hresp.Truncated {
				res.Summary.Truncated = true
			}
		} else if used && herr != nil {
			herrLower := strings.ToLower(herr.Error())
			if strings.Contains(herrLower, "operation not permitted") || strings.Contains(herrLower, "permission denied") {
				permWarn := i18n.L(lang,
					"内置 ctnetlink 引擎需要 root / CAP_NET_ADMIN 权限，请开启顶部「sudo」开关以启用零依赖读写排查。",
					"Built-in ctnetlink engine requires root / CAP_NET_ADMIN privileges. Enable the header 'sudo' toggle for zero-dependency read/write inspection.")
				if !containsString(res.Warnings, permWarn) {
					res.Warnings = append(res.Warnings, permWarn)
				}
			}
		}
	}

	return res, nil
}

// BuildConntrackListResult parses probe sections into a structured ConntrackListResult (exported for unit tests).
func BuildConntrackListResult(hostID string, sec map[string]string, dockerOnly bool, lang string, useSudo bool, sshUser string) *model.ConntrackListResult {
	meta := make(map[string]string)
	for _, line := range strings.Split(sec["WEBOPS_CT_META"], "\n") {
		if kv := strings.SplitN(strings.TrimSpace(line), "=", 2); len(kv) == 2 {
			meta[kv[0]] = strings.TrimSpace(kv[1])
		}
	}

	osName := meta["OS"]
	if osName == "" {
		osName = "Linux"
	}

	res := &model.ConntrackListResult{
		HostID:        hostID,
		OS:            osName,
		Source:        "unavailable",
		ToolAvailable: meta["CT_TOOL"] == "1",
		DockerRunning: meta["DOCKER_RUNNING"] == "1",
		DockerOnly:    dockerOnly,
		Networks:      []model.DockerConntrackNetwork{},
		Containers:    []model.DockerConntrackContainer{},
		Entries:       []model.ConntrackEntry{},
		Warnings:      []string{},
		CollectedAt:   time.Now().UTC(),
	}

	if !strings.EqualFold(osName, "Linux") {
		res.Source = "unsupported"
		res.Warnings = append(res.Warnings, i18n.L(lang,
			fmt.Sprintf("当前主机操作系统为 %s，netfilter conntrack 仅适用于 Linux 内核。", osName),
			fmt.Sprintf("Host OS is %s; Linux netfilter conntrack is only available on Linux hosts.", osName)))
		return res
	}

	res.Summary.TotalTableCount, _ = strconv.Atoi(meta["CT_COUNT"])
	res.Summary.TableMax, _ = strconv.Atoi(meta["CT_MAX"])

	nets, containers, containerByIP := ParseDockerNetworksAndContainers(sec["WEBOPS_CT_DOCKER_NETS"], sec["WEBOPS_CT_DOCKER_PS"])
	res.Networks = nets
	res.Containers = containers
	dockerPorts := ParseDockerPorts(sec["WEBOPS_CT_DOCKER_PS"])

	publishedByProtoPort := make(map[string]model.DockerPortMapping)
	for _, dp := range dockerPorts {
		if dp.HostPort > 0 {
			publishedByProtoPort[strings.ToLower(dp.Protocol)+":"+strconv.Itoa(dp.HostPort)] = dp
		}
	}

	type parsedSubnet struct {
		cidr    *net.IPNet
		name    string
		gateway string
	}
	var subnets []parsedSubnet
	for _, dn := range nets {
		if dn.Subnet == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(dn.Subnet)
		if err != nil {
			continue
		}
		subnets = append(subnets, parsedSubnet{
			cidr:    ipNet,
			name:    dn.Name,
			gateway: dn.Gateway,
		})
	}

	rawBlock := sec["WEBOPS_CT_ENTRIES"]
	var rawLines []string
	for _, line := range strings.Split(rawBlock, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "SRC=") {
			res.Source = strings.TrimPrefix(t, "SRC=")
			continue
		}
		rawLines = append(rawLines, t)
	}
	if len(rawLines) > conntrackMaxScanLines {
		res.Summary.Truncated = true
		rawLines = rawLines[:conntrackMaxScanLines]
	}

	ctErr := strings.TrimSpace(sec["WEBOPS_CT_ERR"])
	if ctErr != "" && !strings.Contains(strings.ToLower(ctErr), "flow entries have been shown") {
		if strings.Contains(strings.ToLower(ctErr), "operation not permitted") ||
			strings.Contains(strings.ToLower(ctErr), "permission denied") ||
			strings.Contains(strings.ToLower(ctErr), "must be root") {
			res.Warnings = append(res.Warnings, i18n.L(lang,
				"读取 conntrack 需要 root / CAP_NET_ADMIN 权限，请在页面顶部开启「sudo」开关后重试。",
				"Reading conntrack requires root / CAP_NET_ADMIN privileges. Enable the 'sudo' toggle in the header and retry."))
		} else {
			res.Warnings = append(res.Warnings, ctErr)
		}
	}

	if !res.ToolAvailable {
		res.Warnings = append(res.Warnings, i18n.L(lang,
			"宿主机未安装 conntrack 命令行工具（当前仅支持通过 /proc/net/nf_conntrack 只读查看）；如需删除或修改记录，请安装 conntrack（apt install conntrack / yum install conntrack-tools）。",
			"conntrack CLI is not installed on this host (read-only fallback via /proc/net/nf_conntrack). Install conntrack (apt install conntrack / yum install conntrack-tools) to delete or edit entries."))
	}
	if !useSudo && strings.TrimSpace(sshUser) != "root" && res.ToolAvailable {
		res.Warnings = append(res.Warnings, i18n.L(lang,
			"当前以非 root 且未开启 sudo 模式运行，删除或修改 conntrack 记录通常需要开启顶部「sudo」开关。",
			"Running as non-root with sudo OFF; deleting or modifying conntrack entries usually requires enabling the header 'sudo' toggle."))
	}
	if res.Summary.TableMax > 0 && res.Summary.TotalTableCount > 0 {
		pct := float64(res.Summary.TotalTableCount) * 100 / float64(res.Summary.TableMax)
		if pct >= 80 {
			res.Warnings = append(res.Warnings, i18n.L(lang,
				fmt.Sprintf("内核 nf_conntrack 连接追踪表使用率已达 %.1f%%（%d / %d），高水位可能导致新建连接丢包！", pct, res.Summary.TotalTableCount, res.Summary.TableMax),
				fmt.Sprintf("Kernel nf_conntrack table usage is %.1f%% (%d / %d); exhaustion will drop new connections!", pct, res.Summary.TotalTableCount, res.Summary.TableMax)))
		}
	}

	var allEntries []model.ConntrackEntry
	for _, line := range rawLines {
		entry, ok := ParseConntrackLine(line)
		if !ok {
			continue
		}

		// Determine NAT type
		isDNAT := (entry.ReplySrc != "" && entry.OrigDst != "" && entry.OrigDst != entry.ReplySrc) ||
			(entry.OrigDport > 0 && entry.ReplySport > 0 && entry.OrigDport != entry.ReplySport)
		isSNAT := (entry.ReplyDst != "" && entry.OrigSrc != "" && entry.OrigSrc != entry.ReplyDst) ||
			(entry.OrigSport > 0 && entry.ReplyDport > 0 && entry.OrigSport != entry.ReplyDport)
		switch {
		case isDNAT && isSNAT:
			entry.NATType = "DNAT+SNAT"
		case isDNAT:
			entry.NATType = "DNAT"
		case isSNAT:
			entry.NATType = "SNAT"
		default:
			entry.NATType = "NONE"
		}

		// Match Docker containers, Docker bridge subnets, dead container IPs, and published ports
		ips := []string{entry.OrigSrc, entry.OrigDst, entry.ReplySrc, entry.ReplyDst}
		deadSeen := make(map[string]bool)
		for _, ipStr := range ips {
			if ipStr == "" {
				continue
			}
			if ctr, exists := containerByIP[ipStr]; exists {
				entry.IsDocker = true
				if entry.ContainerName == "" {
					entry.ContainerName = ctr.Name
					entry.ContainerID = ctr.ID
					entry.DockerNetwork = ctr.Network
				}
				continue
			}
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			for _, sn := range subnets {
				if !sn.cidr.Contains(ip) {
					continue
				}
				entry.IsDocker = true
				if entry.DockerNetwork == "" {
					entry.DockerNetwork = sn.name
				}
				// Check if this Docker subnet IP is an orphan / dead container IP
				if ipStr != sn.gateway && !isNetworkOrBroadcast(ip, sn.cidr) && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
					if !deadSeen[ipStr] {
						deadSeen[ipStr] = true
						entry.DeadIPs = append(entry.DeadIPs, ipStr)
					}
				}
				break
			}
		}

		if !entry.IsDocker && (isDNAT || isSNAT) && entry.OrigDport > 0 {
			if dp, exists := publishedByProtoPort[entry.Protocol+":"+strconv.Itoa(entry.OrigDport)]; exists {
				entry.IsDocker = true
				if entry.ContainerName == "" {
					entry.ContainerName = dp.ContainerName
					entry.ContainerID = dp.ContainerID
				}
			}
		}

		// Zombie / stale classification
		if len(entry.DeadIPs) > 0 {
			entry.IsZombie = true
			entry.ZombieLevel = "critical"
			entry.ZombieReasons = append(entry.ZombieReasons, "dead_container_ip")
		}
		if hasConntrackFlag(entry.Flags, "UNREPLIED") {
			entry.IsZombie = true
			if entry.ZombieLevel == "" {
				entry.ZombieLevel = "warn"
			}
			entry.ZombieReasons = append(entry.ZombieReasons, "unreplied")
		}
		if entry.Protocol == "tcp" && staleTCPStates[entry.State] {
			entry.IsZombie = true
			if entry.ZombieLevel == "" {
				entry.ZombieLevel = "warn"
			}
			entry.ZombieReasons = append(entry.ZombieReasons, "stale_tcp")
		}

		entry.LinkSummary = buildConntrackLinkSummary(entry, containerByIP, deadSeen)

		if entry.IsDocker {
			res.Summary.DockerCount++
		}
		if dockerOnly && !entry.IsDocker {
			continue
		}

		if entry.NATType != "NONE" {
			res.Summary.NATCount++
		}
		if entry.IsZombie {
			res.Summary.ZombieCount++
			for _, r := range entry.ZombieReasons {
				switch r {
				case "dead_container_ip":
					res.Summary.DeadIPCount++
				case "unreplied":
					res.Summary.UnrepliedCount++
				case "stale_tcp":
					res.Summary.StaleTCPCount++
				}
			}
		}

		allEntries = append(allEntries, entry)
	}

	// Sort: critical zombies first, then warn zombies, then DNAT/SNAT, then shortest timeout
	sort.SliceStable(allEntries, func(i, j int) bool {
		pi := conntrackSortPriority(allEntries[i])
		pj := conntrackSortPriority(allEntries[j])
		if pi != pj {
			return pi < pj
		}
		if allEntries[i].Timeout != allEntries[j].Timeout {
			return allEntries[i].Timeout < allEntries[j].Timeout
		}
		return allEntries[i].ID < allEntries[j].ID
	})

	res.Entries = allEntries
	res.Summary.ReturnedCount = len(allEntries)
	if res.Summary.TotalTableCount == 0 && len(rawLines) > 0 {
		res.Summary.TotalTableCount = len(rawLines)
	}
	return res
}

func conntrackSortPriority(e model.ConntrackEntry) int {
	if e.IsZombie && e.ZombieLevel == "critical" {
		return 0
	}
	if e.IsZombie {
		return 1
	}
	if e.NATType != "NONE" {
		return 2
	}
	return 3
}

func hasConntrackFlag(flags []string, target string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, target) {
			return true
		}
	}
	return false
}

func isNetworkOrBroadcast(ip net.IP, ipNet *net.IPNet) bool {
	if ip4 := ip.To4(); ip4 != nil {
		net4 := ipNet.IP.To4()
		if net4 == nil || len(ipNet.Mask) != 4 {
			return false
		}
		if ip4.Equal(net4) {
			return true
		}
		bcast := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			bcast[i] = net4[i] | ^ipNet.Mask[i]
		}
		return ip4.Equal(bcast)
	}
	return ip.Equal(ipNet.IP)
}

func formatEndpoint(ip string, port int) string {
	if port > 0 {
		if strings.Contains(ip, ":") {
			return fmt.Sprintf("[%s]:%d", ip, port)
		}
		return fmt.Sprintf("%s:%d", ip, port)
	}
	return ip
}

func labelIP(ip string, port int, containerByIP map[string]model.DockerConntrackContainer, deadSet map[string]bool) string {
	ep := formatEndpoint(ip, port)
	if ctr, ok := containerByIP[ip]; ok {
		return fmt.Sprintf("%s (%s)", ctr.Name, ep)
	}
	if deadSet[ip] {
		return fmt.Sprintf("DEAD:%s", ep)
	}
	return ep
}

func buildConntrackLinkSummary(e model.ConntrackEntry, containerByIP map[string]model.DockerConntrackContainer, deadSet map[string]bool) string {
	origSrc := labelIP(e.OrigSrc, e.OrigSport, containerByIP, deadSet)
	origDst := labelIP(e.OrigDst, e.OrigDport, containerByIP, deadSet)
	switch e.NATType {
	case "DNAT":
		return fmt.Sprintf("%s -> %s [DNAT] -> %s", origSrc, origDst, labelIP(e.ReplySrc, e.ReplySport, containerByIP, deadSet))
	case "SNAT":
		return fmt.Sprintf("%s -> [SNAT %s] -> %s", origSrc, formatEndpoint(e.ReplyDst, e.ReplyDport), origDst)
	case "DNAT+SNAT":
		return fmt.Sprintf("%s -> %s [DNAT->%s, SNAT->%s]", origSrc, origDst, labelIP(e.ReplySrc, e.ReplySport, containerByIP, deadSet), formatEndpoint(e.ReplyDst, e.ReplyDport))
	default:
		return fmt.Sprintf("%s -> %s", origSrc, origDst)
	}
}

// ParseDockerNetworksAndContainers parses `docker network inspect` + `docker ps` outputs.
func ParseDockerNetworksAndContainers(netRaw, psRaw string) ([]model.DockerConntrackNetwork, []model.DockerConntrackContainer, map[string]model.DockerConntrackContainer) {
	var networks []model.DockerConntrackNetwork
	containerMap := make(map[string]*model.DockerConntrackContainer)
	byIP := make(map[string]model.DockerConntrackContainer)

	// Parse docker ps for image/state metadata
	psMeta := make(map[string][2]string) // shortID or name -> [image, status]
	for _, line := range strings.Split(psRaw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		cid := strings.TrimSpace(parts[0])
		cname := strings.TrimSpace(parts[1])
		image := strings.TrimSpace(parts[2])
		status := ""
		if len(parts) >= 5 {
			status = strings.TrimSpace(parts[4])
		}
		psMeta[cname] = [2]string{image, status}
		if len(cid) >= 12 {
			psMeta[cid[:12]] = [2]string{image, status}
		}
	}

	for _, line := range strings.Split(netRaw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		netName := strings.TrimSpace(parts[0])
		driver := strings.TrimSpace(parts[1])
		ipamSpec := strings.TrimSpace(parts[2])
		for _, item := range strings.Split(ipamSpec, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			sg := strings.SplitN(item, "|", 2)
			subnet := strings.TrimSpace(sg[0])
			gw := ""
			if len(sg) > 1 {
				gw = strings.TrimSpace(sg[1])
			}
			if subnet != "" {
				networks = append(networks, model.DockerConntrackNetwork{
					Name:    netName,
					Driver:  driver,
					Subnet:  subnet,
					Gateway: gw,
				})
			}
		}
		if len(parts) < 4 {
			continue
		}
		for _, cItem := range strings.Split(strings.TrimSpace(parts[3]), ",") {
			cItem = strings.TrimSpace(cItem)
			if cItem == "" {
				continue
			}
			cp := strings.Split(cItem, "|")
			if len(cp) < 3 {
				continue
			}
			cid := strings.TrimSpace(cp[0])
			if len(cid) > 12 {
				cid = cid[:12]
			}
			cname := strings.TrimPrefix(strings.TrimSpace(cp[1]), "/")
			ipv4 := stripCIDRPrefix(cp[2])
			ipv6 := ""
			if len(cp) >= 4 {
				ipv6 = stripCIDRPrefix(cp[3])
			}
			key := cid
			if key == "" {
				key = cname
			}
			ctr, ok := containerMap[key]
			if !ok {
				meta := psMeta[cname]
				if meta[0] == "" {
					meta = psMeta[cid]
				}
				ctr = &model.DockerConntrackContainer{
					ID:      cid,
					Name:    cname,
					Image:   meta[0],
					Network: netName,
					IPs:     []string{},
					State:   meta[1],
				}
				containerMap[key] = ctr
			}
			for _, ip := range []string{ipv4, ipv6} {
				if ip == "" {
					continue
				}
				if !containsString(ctr.IPs, ip) {
					ctr.IPs = append(ctr.IPs, ip)
				}
				byIP[ip] = *ctr
			}
		}
	}

	var containers []model.DockerConntrackContainer
	for _, ctr := range containerMap {
		containers = append(containers, *ctr)
	}
	sort.Slice(containers, func(i, j int) bool {
		return containers[i].Name < containers[j].Name
	})
	return networks, containers, byIP
}

func stripCIDRPrefix(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		return s[:idx]
	}
	return s
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// ParseConntrackLine parses a single line from `conntrack -L -o extended,id`, `conntrack -L`, or `/proc/net/nf_conntrack`.
func ParseConntrackLine(line string) (model.ConntrackEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return model.ConntrackEntry{}, false
	}

	e := model.ConntrackEntry{
		RawLine: line,
		Flags:   []string{},
		NATType: "NONE",
	}

	idx := 0
	if fields[0] == "ipv4" || fields[0] == "ipv6" {
		if len(fields) < 7 {
			return model.ConntrackEntry{}, false
		}
		e.Family = fields[0]
		e.Protocol = strings.ToLower(fields[2])
		e.ProtoNum, _ = strconv.Atoi(fields[3])
		e.Timeout, _ = strconv.Atoi(fields[4])
		idx = 5
	} else {
		e.Protocol = strings.ToLower(fields[0])
		e.ProtoNum, _ = strconv.Atoi(fields[1])
		e.Timeout, _ = strconv.Atoi(fields[2])
		idx = 3
	}

	if idx < len(fields) && !strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "[") {
		cand := strings.ToUpper(fields[idx])
		if validTCPStates[cand] || cand == "UNREPLIED" {
			e.State = cand
			idx++
		}
	}

	tupleIdx := 0 // 1 = original, 2 = reply
	seenReplyICMPID := false
	afterReplyMeta := false

	for ; idx < len(fields); idx++ {
		tok := fields[idx]
		if strings.HasPrefix(tok, "[") && strings.HasSuffix(tok, "]") {
			flag := strings.TrimSpace(tok[1 : len(tok)-1])
			if flag != "" && !containsString(e.Flags, flag) {
				e.Flags = append(e.Flags, flag)
			}
			if tupleIdx == 2 {
				afterReplyMeta = true
			}
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "src":
			tupleIdx++
			if tupleIdx == 1 {
				e.OrigSrc = v
			} else if tupleIdx == 2 {
				e.ReplySrc = v
			}
		case "dst":
			if tupleIdx == 1 {
				e.OrigDst = v
			} else if tupleIdx == 2 {
				e.ReplyDst = v
			}
		case "sport":
			p, _ := strconv.Atoi(v)
			if tupleIdx == 1 {
				e.OrigSport = p
			} else if tupleIdx == 2 {
				e.ReplySport = p
			}
		case "dport":
			p, _ := strconv.Atoi(v)
			if tupleIdx == 1 {
				e.OrigDport = p
			} else if tupleIdx == 2 {
				e.ReplyDport = p
			}
		case "type":
			t, _ := strconv.Atoi(v)
			if tupleIdx == 1 {
				e.ICMPType = t
				e.HasICMP = true
			}
		case "code":
			c, _ := strconv.Atoi(v)
			if tupleIdx == 1 {
				e.ICMPCode = c
				e.HasICMP = true
			}
		case "id":
			if (e.Protocol == "icmp" || e.Protocol == "icmpv6") && tupleIdx == 1 && !afterReplyMeta {
				e.ICMPID, _ = strconv.Atoi(v)
				e.HasICMP = true
			} else if (e.Protocol == "icmp" || e.Protocol == "icmpv6") && tupleIdx == 2 && !seenReplyICMPID && !afterReplyMeta {
				seenReplyICMPID = true
			} else {
				e.CTID = v
			}
		case "packets":
			n, _ := strconv.ParseUint(v, 10, 64)
			if tupleIdx == 1 {
				e.PacketsOrig = n
			} else if tupleIdx == 2 {
				e.PacketsReply = n
			}
		case "bytes":
			n, _ := strconv.ParseUint(v, 10, 64)
			if tupleIdx == 1 {
				e.BytesOrig = n
			} else if tupleIdx == 2 {
				e.BytesReply = n
			}
		case "mark":
			e.Mark = v
			if tupleIdx == 2 {
				afterReplyMeta = true
			}
		case "zone":
			e.Zone, _ = strconv.Atoi(v)
			if tupleIdx == 2 {
				afterReplyMeta = true
			}
		case "use":
			e.Use, _ = strconv.Atoi(v)
			if tupleIdx == 2 {
				afterReplyMeta = true
			}
		}
	}

	if e.OrigSrc == "" || e.OrigDst == "" || e.Protocol == "" {
		return model.ConntrackEntry{}, false
	}
	if e.Family == "" {
		if strings.Contains(e.OrigSrc, ":") {
			e.Family = "ipv6"
		} else {
			e.Family = "ipv4"
		}
	}

	if e.CTID != "" {
		e.ID = "ct-" + e.CTID
	} else {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s:%d->%s:%d|%d:%d:%d",
			e.Family, e.Protocol, e.Zone, e.OrigSrc, e.OrigSport, e.OrigDst, e.OrigDport, e.ICMPType, e.ICMPCode, e.ICMPID)))
		e.ID = hex.EncodeToString(h[:8])
	}
	return e, true
}

func validateConntrackTuple(t model.ConntrackTuple) (family string, proto string, err error) {
	proto = strings.ToLower(strings.TrimSpace(t.Protocol))
	if !validCTProtocols[proto] {
		return "", "", fmt.Errorf("unsupported conntrack protocol: %s", t.Protocol)
	}
	srcIP := net.ParseIP(strings.TrimSpace(t.OrigSrc))
	dstIP := net.ParseIP(strings.TrimSpace(t.OrigDst))
	if srcIP == nil || dstIP == nil {
		return "", "", fmt.Errorf("invalid origSrc or origDst IP address")
	}
	family = strings.ToLower(strings.TrimSpace(t.Family))
	if family == "" {
		if srcIP.To4() == nil {
			family = "ipv6"
		} else {
			family = "ipv4"
		}
	}
	if family != "ipv4" && family != "ipv6" {
		return "", "", fmt.Errorf("invalid address family: %s", family)
	}
	if (family == "ipv4" && (srcIP.To4() == nil || dstIP.To4() == nil)) ||
		(family == "ipv6" && (srcIP.To4() != nil || dstIP.To4() != nil)) {
		return "", "", fmt.Errorf("origSrc/origDst do not match family %s", family)
	}
	if t.OrigSport < 0 || t.OrigSport > 65535 || t.OrigDport < 0 || t.OrigDport > 65535 {
		return "", "", fmt.Errorf("port out of range (0-65535)")
	}
	if t.Zone < 0 || t.Zone > 65535 {
		return "", "", fmt.Errorf("zone out of range (0-65535)")
	}
	if t.ICMPType < 0 || t.ICMPType > 255 || t.ICMPCode < 0 || t.ICMPCode > 255 || t.ICMPID < 0 || t.ICMPID > 65535 {
		return "", "", fmt.Errorf("invalid ICMP parameters")
	}
	return family, proto, nil
}

func buildTupleMatchArgs(t model.ConntrackTuple) ([]string, string, string, error) {
	family, proto, err := validateConntrackTuple(t)
	if err != nil {
		return nil, "", "", err
	}
	args := []string{
		"-f", family,
		"-p", proto,
		"-s", shellQuote(strings.TrimSpace(t.OrigSrc)),
		"-d", shellQuote(strings.TrimSpace(t.OrigDst)),
	}
	if portCTProtocols[proto] {
		if t.OrigSport > 0 {
			args = append(args, "--sport", strconv.Itoa(t.OrigSport))
		}
		if t.OrigDport > 0 {
			args = append(args, "--dport", strconv.Itoa(t.OrigDport))
		}
	} else if (proto == "icmp" || proto == "icmpv6") && t.HasICMP {
		if proto == "icmp" {
			args = append(args, "--icmp-type", strconv.Itoa(t.ICMPType), "--icmp-code", strconv.Itoa(t.ICMPCode), "--icmp-id", strconv.Itoa(t.ICMPID))
		} else {
			args = append(args, "--icmpv6-type", strconv.Itoa(t.ICMPType), "--icmpv6-code", strconv.Itoa(t.ICMPCode), "--icmpv6-id", strconv.Itoa(t.ICMPID))
		}
	}
	if t.Zone > 0 {
		args = append(args, "-w", strconv.Itoa(t.Zone))
	}
	return args, family, proto, nil
}

func validateNATSpec(spec, family string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", nil
	}
	host := spec
	portStr := ""
	if strings.HasPrefix(spec, "[") {
		h, p, err := net.SplitHostPort(spec)
		if err != nil {
			return "", fmt.Errorf("invalid IPv6 NAT address: %s", spec)
		}
		host, portStr = h, p
	} else if strings.Count(spec, ":") == 1 {
		h, p, err := net.SplitHostPort(spec)
		if err != nil {
			return "", fmt.Errorf("invalid NAT address: %s", spec)
		}
		host, portStr = h, p
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("invalid NAT IP address: %s", spec)
	}
	if (family == "ipv4" && ip.To4() == nil) || (family == "ipv6" && ip.To4() != nil) {
		return "", fmt.Errorf("NAT IP %s does not match family %s", host, family)
	}
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid NAT port: %s", portStr)
		}
		if family == "ipv6" {
			return fmt.Sprintf("[%s]:%d", ip.String(), p), nil
		}
		return fmt.Sprintf("%s:%d", ip.String(), p), nil
	}
	return ip.String(), nil
}

// BuildConntrackDeleteCommand builds a safe shell command to delete one conntrack entry.
func BuildConntrackDeleteCommand(t model.ConntrackTuple) (string, error) {
	args, _, _, err := buildTupleMatchArgs(t)
	if err != nil {
		return "", err
	}
	return "conntrack -D " + strings.Join(args, " "), nil
}

// BuildConntrackUpdateCommand builds a safe shell command for `update` (`conntrack -U`)
// or `replace` (`conntrack -D ... && conntrack -I ...`).
func BuildConntrackUpdateCommand(req model.ConntrackUpdateRequest) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "update"
	}
	if mode != "update" && mode != "replace" {
		return "", fmt.Errorf("invalid update mode: %s", req.Mode)
	}

	matchArgs, _, proto, err := buildTupleMatchArgs(req.Target)
	if err != nil {
		return "", err
	}

	var timeoutVal int
	hasTimeout := false
	if req.Timeout != nil {
		if *req.Timeout < 1 || *req.Timeout > 864000 {
			return "", fmt.Errorf("timeout must be between 1 and 864000 seconds")
		}
		timeoutVal = *req.Timeout
		hasTimeout = true
	}

	markStr := strings.TrimSpace(req.Mark)
	if markStr != "" && !conntrackMarkRe.MatchString(markStr) {
		return "", fmt.Errorf("invalid conntrack mark: %s", markStr)
	}

	stateStr := strings.ToUpper(strings.TrimSpace(req.State))
	if stateStr != "" {
		if proto != "tcp" {
			return "", fmt.Errorf("TCP state can only be set for tcp entries")
		}
		if !validTCPStates[stateStr] {
			return "", fmt.Errorf("invalid TCP state: %s", stateStr)
		}
	}

	var statusBits []string
	if strings.TrimSpace(req.Status) != "" {
		for _, part := range strings.Split(req.Status, ",") {
			bit := strings.ToUpper(strings.TrimSpace(part))
			if bit == "" {
				continue
			}
			if !validCTStatusBits[bit] {
				return "", fmt.Errorf("invalid conntrack status flag: %s", bit)
			}
			statusBits = append(statusBits, bit)
		}
	}

	if mode == "update" {
		if !hasTimeout && markStr == "" && stateStr == "" && len(statusBits) == 0 {
			return "", fmt.Errorf("at least one of timeout, mark, state, or status must be provided")
		}
		args := append([]string{}, matchArgs...)
		if stateStr != "" {
			args = append(args, "--state", stateStr)
		}
		if hasTimeout {
			args = append(args, "-t", strconv.Itoa(timeoutVal))
		}
		if markStr != "" {
			args = append(args, "-m", shellQuote(markStr))
		}
		if len(statusBits) > 0 {
			args = append(args, "-u", strings.Join(statusBits, ","))
		}
		return "conntrack -U " + strings.Join(args, " "), nil
	}

	// Replace mode: delete old entry, then create replacement entry via `conntrack -I`
	delCmd := "conntrack -D " + strings.Join(matchArgs, " ")

	newTuple := req.Target
	if strings.TrimSpace(req.NewOrigSrc) != "" {
		newTuple.OrigSrc = strings.TrimSpace(req.NewOrigSrc)
	}
	if strings.TrimSpace(req.NewOrigDst) != "" {
		newTuple.OrigDst = strings.TrimSpace(req.NewOrigDst)
	}
	if req.NewOrigSport > 0 {
		newTuple.OrigSport = req.NewOrigSport
	}
	if req.NewOrigDport > 0 {
		newTuple.OrigDport = req.NewOrigDport
	}
	createArgs, newFamily, newProto, err := buildTupleMatchArgs(newTuple)
	if err != nil {
		return "", err
	}
	if !hasTimeout {
		timeoutVal = 120
	}
	if newProto == "tcp" {
		if stateStr == "" {
			stateStr = "ESTABLISHED"
		}
		createArgs = append(createArgs, "--state", stateStr)
	}
	createArgs = append(createArgs, "-t", strconv.Itoa(timeoutVal))

	dstNAT, err := validateNATSpec(req.NewDstNAT, newFamily)
	if err != nil {
		return "", err
	}
	srcNAT, err := validateNATSpec(req.NewSrcNAT, newFamily)
	if err != nil {
		return "", err
	}
	if dstNAT != "" {
		createArgs = append(createArgs, "--dst-nat", shellQuote(dstNAT))
	}
	if srcNAT != "" {
		createArgs = append(createArgs, "--src-nat", shellQuote(srcNAT))
	}
	if markStr != "" {
		createArgs = append(createArgs, "-m", shellQuote(markStr))
	}
	if len(statusBits) > 0 {
		createArgs = append(createArgs, "-u", strings.Join(statusBits, ","))
	}

	createCmd := "conntrack -I " + strings.Join(createArgs, " ")
	return delCmd + " && " + createCmd, nil
}

// DeleteConntrackEntries deletes one or more exact conntrack entries on the remote Linux host.
func (m *Manager) DeleteConntrackEntries(ctx context.Context, host *model.Host, req model.ConntrackDeleteRequest, lang string, useSudo bool) (*model.ConntrackActionResult, error) {
	if len(req.Entries) == 0 {
		return nil, fmt.Errorf("%s", i18n.L(lang, "请至少选择一条 conntrack 记录", "Please select at least one conntrack entry"))
	}
	if len(req.Entries) > 200 {
		return nil, fmt.Errorf("%s", i18n.L(lang, "单次最多批量删除 200 条记录", "Batch delete is limited to 200 entries per request"))
	}

	var cmds []string
	for _, entry := range req.Entries {
		cmd, err := BuildConntrackDeleteCommand(entry)
		if err != nil {
			return nil, err
		}
		cmds = append(cmds, cmd)
	}

	var script strings.Builder
	script.WriteString(`export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"` + "\n")
	script.WriteString(`if ! command -v conntrack >/dev/null 2>&1; then echo "WEBOPS_CT_MISSING_TOOL"; exit 127; fi` + "\n")
	for i, cmd := range cmds {
		script.WriteString(fmt.Sprintf("if OUT=$(%s 2>&1); then echo \"OK:%d:$(printf '%%s' \"$OUT\" | tr '\\n' ' ')\"; else echo \"ERR:%d:$(printf '%%s' \"$OUT\" | tr '\\n' ' ')\"; fi\n", cmd, i, i))
	}

	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, script.String(), useSudo)
	if strings.Contains(stdout, "WEBOPS_CT_MISSING_TOOL") {
		// Automatic zero-dependency fallback via embedded pure-Go ctnetlink helper
		if hresp, used, herr := m.runConntrackNethelper(pctx, host, map[string]any{
			"action":  "delete",
			"entries": req.Entries,
		}, useSudo); used {
			if herr != nil {
				return nil, fmt.Errorf("ctnetlink delete failed: %w", herr)
			}
			res := &model.ConntrackActionResult{
				OK:      hresp.OK,
				Deleted: hresp.Deleted,
				Failed:  hresp.Failed,
				Command: "webops-nethelper conntrack (ctnetlink delete)",
				Errors:  hresp.Errors,
			}
			if res.Deleted == 0 && res.Failed > 0 {
				return res, fmt.Errorf("%s", strings.Join(res.Errors, "; "))
			}
			return res, nil
		}
		return nil, fmt.Errorf("%s", i18n.L(lang,
			"宿主机未安装 conntrack 命令，请先安装 conntrack（apt install conntrack / yum install conntrack-tools）",
			"conntrack CLI is not installed on this host (install conntrack / conntrack-tools first)"))
	}
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("delete conntrack failed: %v (%s)", err, strings.TrimSpace(stderr))
	}

	res := &model.ConntrackActionResult{
		Command: strings.Join(cmds, "\n"),
		Output:  strings.TrimSpace(stdout),
	}
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "OK:") {
			res.Deleted++
		} else if strings.HasPrefix(line, "ERR:") {
			res.Failed++
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 {
				res.Errors = append(res.Errors, strings.TrimSpace(parts[2]))
			}
		}
	}
	res.OK = res.Failed == 0 && res.Deleted > 0
	if res.Deleted == 0 && res.Failed > 0 {
		return res, fmt.Errorf("%s", strings.Join(res.Errors, "; "))
	}
	return res, nil
}

// UpdateConntrackEntry modifies an existing conntrack entry in-place (`conntrack -U`)
// or recreates it with updated NAT/tuple fields (`conntrack -D && conntrack -I`).
func (m *Manager) UpdateConntrackEntry(ctx context.Context, host *model.Host, req model.ConntrackUpdateRequest, lang string, useSudo bool) (*model.ConntrackActionResult, error) {
	cmd, err := BuildConntrackUpdateCommand(req)
	if err != nil {
		return nil, err
	}

	script := `export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"
if ! command -v conntrack >/dev/null 2>&1; then echo "WEBOPS_CT_MISSING_TOOL"; exit 127; fi
` + cmd

	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	stdout, stderr, code, err := m.sshMgr.ExecOutputWithSudo(pctx, host, script, useSudo)
	if strings.Contains(stdout, "WEBOPS_CT_MISSING_TOOL") {
		// Automatic zero-dependency fallback via embedded pure-Go ctnetlink helper
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode == "" {
			mode = "update"
		}
		payload := map[string]any{
			"action":       "update",
			"mode":         mode,
			"target":       req.Target,
			"timeout":      req.Timeout,
			"mark":         req.Mark,
			"state":        req.State,
			"status":       req.Status,
			"newDstNat":    req.NewDstNAT,
			"newSrcNat":    req.NewSrcNAT,
			"newOrigSrc":   req.NewOrigSrc,
			"newOrigDst":   req.NewOrigDst,
			"newOrigSport": req.NewOrigSport,
			"newOrigDport": req.NewOrigDport,
		}
		if hresp, used, herr := m.runConntrackNethelper(pctx, host, payload, useSudo); used {
			if herr != nil {
				return nil, fmt.Errorf("ctnetlink %s failed: %w", mode, herr)
			}
			return &model.ConntrackActionResult{
				OK:      hresp.OK,
				Updated: hresp.Updated,
				Command: fmt.Sprintf("webops-nethelper conntrack (ctnetlink %s)", mode),
			}, nil
		}
		return nil, fmt.Errorf("%s", i18n.L(lang,
			"宿主机未安装 conntrack 命令，请先安装 conntrack（apt install conntrack / yum install conntrack-tools）",
			"conntrack CLI is not installed on this host (install conntrack / conntrack-tools first)"))
	}
	combined := strings.TrimSpace(strings.TrimSpace(stdout) + "\n" + strings.TrimSpace(stderr))
	if err != nil || code != 0 {
		return nil, fmt.Errorf("%s", combined)
	}
	return &model.ConntrackActionResult{
		OK:      true,
		Updated: 1,
		Command: cmd,
		Output:  combined,
	}, nil
}
