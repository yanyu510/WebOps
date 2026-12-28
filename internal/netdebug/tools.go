package netdebug

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/netdebug/helperbin"
)

type toolSpec struct {
	Name     string
	Category string
	PkgApt   string
	PkgDnf   string
	PkgApk   string
	PkgZyp   string
	PkgPac   string
	PkgBrew  string
}

var trackedTools = []toolSpec{
	{Name: "tcpdump", Category: "capture", PkgApt: "tcpdump", PkgDnf: "tcpdump", PkgApk: "tcpdump", PkgZyp: "tcpdump", PkgPac: "tcpdump", PkgBrew: "tcpdump"},
	{Name: "dumpcap", Category: "capture", PkgApt: "wireshark-common", PkgDnf: "wireshark-cli", PkgApk: "tshark", PkgZyp: "wireshark", PkgPac: "wireshark-cli", PkgBrew: "wireshark"},
	{Name: "tshark", Category: "capture", PkgApt: "tshark", PkgDnf: "wireshark-cli", PkgApk: "tshark", PkgZyp: "wireshark", PkgPac: "wireshark-cli", PkgBrew: "wireshark"},
	{Name: "nsenter", Category: "capture", PkgApt: "util-linux", PkgDnf: "util-linux", PkgApk: "util-linux", PkgZyp: "util-linux", PkgPac: "util-linux", PkgBrew: ""},
	{Name: "ss", Category: "socket", PkgApt: "iproute2", PkgDnf: "iproute", PkgApk: "iproute2", PkgZyp: "iproute2", PkgPac: "iproute2", PkgBrew: ""},
	{Name: "netstat", Category: "socket", PkgApt: "net-tools", PkgDnf: "net-tools", PkgApk: "net-tools", PkgZyp: "net-tools", PkgPac: "net-tools", PkgBrew: ""},
	{Name: "curl", Category: "protocol", PkgApt: "curl", PkgDnf: "curl", PkgApk: "curl", PkgZyp: "curl", PkgPac: "curl", PkgBrew: "curl"},
	{Name: "openssl", Category: "protocol", PkgApt: "openssl", PkgDnf: "openssl", PkgApk: "openssl", PkgZyp: "openssl", PkgPac: "openssl", PkgBrew: "openssl@3"},
	{Name: "dig", Category: "protocol", PkgApt: "dnsutils", PkgDnf: "bind-utils", PkgApk: "bind-tools", PkgZyp: "bind-utils", PkgPac: "bind", PkgBrew: "bind"},
	{Name: "mtr", Category: "diag", PkgApt: "mtr-tiny", PkgDnf: "mtr", PkgApk: "mtr", PkgZyp: "mtr", PkgPac: "mtr", PkgBrew: "mtr"},
	{Name: "traceroute", Category: "diag", PkgApt: "traceroute", PkgDnf: "traceroute", PkgApk: "traceroute", PkgZyp: "traceroute", PkgPac: "traceroute", PkgBrew: ""},
	{Name: "ping", Category: "diag", PkgApt: "iputils-ping", PkgDnf: "iputils", PkgApk: "iputils", PkgZyp: "iputils", PkgPac: "iputils", PkgBrew: ""},
	{Name: "ethtool", Category: "diag", PkgApt: "ethtool", PkgDnf: "ethtool", PkgApk: "ethtool", PkgZyp: "ethtool", PkgPac: "ethtool", PkgBrew: ""},
	{Name: "conntrack", Category: "diag", PkgApt: "conntrack", PkgDnf: "conntrack-tools", PkgApk: "conntrack-tools", PkgZyp: "conntrack-tools", PkgPac: "conntrack-tools", PkgBrew: ""},
	{Name: "iperf3", Category: "speed", PkgApt: "iperf3", PkgDnf: "iperf3", PkgApk: "iperf3", PkgZyp: "iperf3", PkgPac: "iperf3", PkgBrew: "iperf3"},
}

func (s toolSpec) pkgFor(pm string) string {
	switch pm {
	case "apt":
		return s.PkgApt
	case "dnf", "yum":
		return s.PkgDnf
	case "apk":
		return s.PkgApk
	case "zypper":
		return s.PkgZyp
	case "pacman":
		return s.PkgPac
	case "brew":
		return s.PkgBrew
	default:
		return s.PkgApt
	}
}

const toolsProbeScript = `
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
echo "===META==="
echo "OS=$(uname -s 2>/dev/null || echo linux)"
echo "ARCH=$(uname -m 2>/dev/null || true)"
echo "UID=$(id -u)"
if [ "$(id -u)" -eq 0 ]; then
  echo "CAN_SUDO=1"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  echo "CAN_SUDO=1"
else
  echo "CAN_SUDO=0"
fi
PM=""
for p in apt-get dnf yum apk zypper pacman brew; do
  if command -v "$p" >/dev/null 2>&1; then
    case "$p" in
      apt-get) PM="apt" ;;
      *) PM="$p" ;;
    esac
    break
  fi
done
echo "PM=$PM"

echo "===TOOLS==="
for t in tcpdump dumpcap tshark nsenter ss netstat curl openssl dig mtr traceroute ping ethtool conntrack iperf3; do
  p=$(command -v "$t" 2>/dev/null || true)
  printf '%s\t%s\n' "$t" "$p"
done

echo "===IFACES==="
if [ -d /sys/class/net ]; then
  ls -1 /sys/class/net 2>/dev/null
elif command -v ip >/dev/null 2>&1; then
  ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1
elif command -v ifconfig >/dev/null 2>&1; then
  ifconfig -l 2>/dev/null | tr ' ' '\n'
fi

echo "===CONTAINERS==="
for rt in docker podman; do
  if command -v "$rt" >/dev/null 2>&1; then
    ids=$($rt ps -q 2>/dev/null || true)
    if [ -n "$ids" ]; then
      $rt inspect --format "$rt	{{.Id}}	{{.Name}}	{{.Config.Image}}	{{.State.Pid}}" $ids 2>/dev/null || true
    fi
  fi
done
`

// InspectHostTools probes available network debugging tools, package manager, interfaces, and container targets in one SSH RTT.
func (m *Manager) InspectHostTools(ctx context.Context, host *model.Host, lang string, useSudo bool) (*HostToolsReport, error) {
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, toolsProbeScript, useSudo)
	sudoErr := ""
	if (err != nil || strings.TrimSpace(stdout) == "") && useSudo {
		// If sudo escalation failed (e.g. SSH key auth without NOPASSWD or missing password),
		// fall back to probing without sudo so tools/interfaces still load and we can surface the exact sudo error.
		sudoErr = strings.TrimSpace(stderr)
		if sudoErr == "" && err != nil {
			sudoErr = err.Error()
		}
		stdout, stderr, _, err = m.sshMgr.ExecOutputWithSudo(pctx, host, toolsProbeScript, false)
	}
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe host tools failed: %v (%s)", err, strings.TrimSpace(stderr))
	}

	sections := splitDebugSections(stdout)
	meta := parseKVLines(sections["META"])

	pm := meta["PM"]
	isRoot := meta["UID"] == "0"
	canSudo := meta["CAN_SUDO"] == "1" || (useSudo && sudoErr == "")
	if sudoErr != "" {
		canSudo = false
	}
	hostOS := strings.ToLower(strings.TrimSpace(meta["OS"]))
	if hostOS == "" {
		hostOS = "linux"
	}
	hostArch := helperbin.NormalizeArch(strings.TrimSpace(meta["ARCH"]))
	goHelperAvail := helperbin.Available(hostOS, hostArch)

	toolPaths := make(map[string]string)
	for _, ln := range strings.Split(sections["TOOLS"], "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		parts := strings.SplitN(ln, "\t", 2)
		if len(parts) == 2 {
			toolPaths[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	items := make([]ToolItem, 0, len(trackedTools))
	for _, spec := range trackedTools {
		p := toolPaths[spec.Name]
		items = append(items, ToolItem{
			Name:       spec.Name,
			Available:  p != "",
			Path:       p,
			Category:   spec.Category,
			InstallPkg: spec.pkgFor(pm),
		})
	}

	// Determine effective capture engine tier:
	// tcpdump -> dumpcap -> tshark -> embedded pure-Go AF_PACKET (Linux) / BSD BPF (macOS) helper
	engine := "none"
	var note string
	switch {
	case toolPaths["tcpdump"] != "":
		engine = "tcpdump"
		note = i18n.L(lang, "已就绪：优先使用原生 tcpdump 内核 BPF 引擎抓包，输出标准 .pcap 格式", "Ready: using native tcpdump kernel BPF engine, standard .pcap output")
	case toolPaths["dumpcap"] != "":
		engine = "dumpcap"
		note = i18n.L(lang, "未检测到 tcpdump，自动切换为 dumpcap 引擎抓包", "tcpdump not found; falling back to dumpcap engine")
	case toolPaths["tshark"] != "":
		engine = "tshark"
		note = i18n.L(lang, "未检测到 tcpdump，自动切换为 tshark 引擎抓包", "tcpdump not found; falling back to tshark engine")
	case goHelperAvail && hostOS == "darwin":
		engine = "go_bpf"
		note = i18n.L(lang, "未安装 tcpdump，自动启用内嵌纯 Go macOS BSD BPF (/dev/bpf) 抓包引擎（零宿主机工具依赖，兼容 Wireshark .pcap）", "tcpdump not installed; auto-using embedded pure-Go macOS BSD BPF (/dev/bpf) capture (zero host-tool dependency, Wireshark .pcap compatible)")
	case goHelperAvail:
		engine = "go_af_packet"
		note = i18n.L(lang, "未安装 tcpdump，自动启用内嵌纯 Go AF_PACKET 内核抓包引擎（零宿主机工具依赖，支持免 nsenter 容器抓包，兼容 Wireshark .pcap）", "tcpdump not installed; auto-using embedded pure-Go AF_PACKET raw socket capture (zero host-tool dependency, native container netns, Wireshark .pcap compatible)")
	default:
		engine = "none"
		note = i18n.L(lang, "主机缺少 tcpdump 且当前架构无内嵌 Go 引擎，请使用下方「一键安装工具」安装 tcpdump（仍可离线上传 .pcap 分析）", "No tcpdump or embedded Go helper for this architecture; install tcpdump below (offline .pcap upload still works)")
	}

	ifaces := []string{"any"}
	seenIface := map[string]bool{"any": true}
	for _, ln := range strings.Split(sections["IFACES"], "\n") {
		n := strings.TrimSpace(ln)
		if n != "" && !seenIface[n] {
			seenIface[n] = true
			ifaces = append(ifaces, n)
		}
	}

	containers := []ContainerNetTarget{}
	for _, ln := range strings.Split(sections["CONTAINERS"], "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.Split(ln, "\t")
		if len(parts) < 5 {
			continue
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(parts[4]))
		if pid <= 0 {
			continue
		}
		id := strings.TrimSpace(parts[1])
		if len(id) > 12 {
			id = id[:12]
		}
		containers = append(containers, ContainerNetTarget{
			Runtime: strings.TrimSpace(parts[0]),
			ID:      id,
			Name:    strings.TrimPrefix(strings.TrimSpace(parts[2]), "/"),
			Image:   strings.TrimSpace(parts[3]),
			PID:     pid,
		})
	}

	return &HostToolsReport{
		HostID:            host.ID,
		HostName:          host.Name,
		OS:                hostOS,
		Arch:              hostArch,
		GoHelperAvailable: goHelperAvail,
		PackageManager:    pm,
		IsRoot:            isRoot,
		CanSudo:           canSudo,
		SudoError:         sudoErr,
		CaptureEngine:     engine,
		CaptureNote:       note,
		Interfaces:        ifaces,
		Containers:        containers,
		Tools:             items,
		CheckedAt:         time.Now().UTC(),
	}, nil
}

// InstallTools installs allowlisted network debugging packages via the detected OS package manager.
func (m *Manager) InstallTools(ctx context.Context, host *model.Host, tools []string, useSudo bool, lang string) (string, error) {
	if len(tools) == 0 {
		return "", fmt.Errorf("at least one tool must be selected")
	}
	report, err := m.InspectHostTools(ctx, host, lang, useSudo)
	if err != nil {
		return "", err
	}
	pm := report.PackageManager
	if pm == "" {
		return "", fmt.Errorf("%s", i18n.L(lang, "未检测到受支持的包管理器（apt/dnf/yum/apk/zypper/pacman/brew）", "No supported package manager detected (apt/dnf/yum/apk/zypper/pacman/brew)"))
	}

	specMap := make(map[string]toolSpec, len(trackedTools))
	for _, sp := range trackedTools {
		specMap[sp.Name] = sp
	}
	pkgSet := make(map[string]bool)
	var pkgs []string
	for _, t := range tools {
		t = strings.ToLower(strings.TrimSpace(t))
		sp, ok := specMap[t]
		if !ok {
			return "", fmt.Errorf("tool %q is not in the install allowlist", t)
		}
		pkg := sp.pkgFor(pm)
		if pkg != "" && !pkgSet[pkg] {
			pkgSet[pkg] = true
			pkgs = append(pkgs, pkg)
		}
	}
	if len(pkgs) == 0 {
		return "", fmt.Errorf("no installable packages resolved")
	}

	quotedPkgs := make([]string, len(pkgs))
	for i, p := range pkgs {
		quotedPkgs[i] = shellQuote(p)
	}
	pkgArgs := strings.Join(quotedPkgs, " ")

	var cmd string
	switch pm {
	case "apt":
		cmd = fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq %s", pkgArgs)
	case "dnf":
		cmd = fmt.Sprintf("dnf install -y -q %s", pkgArgs)
	case "yum":
		cmd = fmt.Sprintf("yum install -y -q %s", pkgArgs)
	case "apk":
		cmd = fmt.Sprintf("apk add --no-cache %s", pkgArgs)
	case "zypper":
		cmd = fmt.Sprintf("zypper --non-interactive install %s", pkgArgs)
	case "pacman":
		cmd = fmt.Sprintf("pacman -Sy --noconfirm --needed %s", pkgArgs)
	case "brew":
		// Homebrew refuses to run as root on macOS
		useSudo = false
		cmd = fmt.Sprintf(`export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"; HOMEBREW_NO_AUTO_UPDATE=1 brew install %s`, pkgArgs)
	default:
		return "", fmt.Errorf("unsupported package manager: %s", pm)
	}

	ictx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	stdout, stderr, exitCode, runErr := m.sshMgr.ExecOutputWithSudo(ictx, host, cmd, useSudo)
	combined := strings.TrimSpace(stdout + "\n" + stderr)
	if runErr != nil || exitCode != 0 {
		return combined, fmt.Errorf("package install failed (exit %d): %s", exitCode, combined)
	}
	return combined, nil
}

func splitDebugSections(raw string) map[string]string {
	out := make(map[string]string)
	cur := ""
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimSpace(buf.String())
		}
	}
	for _, ln := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 6 {
			flush()
			cur = strings.Trim(trim, "=")
			buf.Reset()
			continue
		}
		if cur != "" {
			buf.WriteString(ln)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

func parseKVLines(text string) map[string]string {
	out := make(map[string]string)
	for _, ln := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}
