package netdebug

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"webops/internal/i18n"
	"webops/internal/model"
)

// ---- 1. Path Diagnostics: Ping / MTR / Traceroute / Path MTU Discovery ----

var (
	pingLossRe = regexp.MustCompile(`([0-9.]+)%\s+packet loss`)
	pingRttRe  = regexp.MustCompile(`(?:min/avg/max/[^=]+)=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)`)
)

func (m *Manager) RunPathDiag(ctx context.Context, host *model.Host, req PathDiagRequest) (*PathDiagResult, error) {
	target, err := ValidateTargetHost(req.Target)
	if err != nil {
		return nil, err
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "ping"
	}
	count := req.Count
	if count <= 0 {
		count = 5
	}
	if count > 20 {
		count = 20
	}
	maxHops := req.MaxHops
	if maxHops <= 0 {
		maxHops = 20
	}
	if maxHops > 35 {
		maxHops = 35
	}

	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	// Priority 1: Embedded pure-Go path diagnostics (ICMP/TCP Ping, UDP+IP_RECVERR Traceroute/MTR, DF Path MTU)
	// Works with zero ping/mtr/traceroute/tracepath installed on host!
	if mode == "ping" || mode == "mtr" || mode == "traceroute" || mode == "mtu" {
		if stdout, used, herr := m.execHelperJSON(pctx, host, "path", map[string]any{
			"mode":       mode,
			"target":     target,
			"count":      count,
			"maxHops":    maxHops,
			"useNumeric": req.UseNumeric,
		}); used {
			if herr != nil {
				return nil, herr
			}
			var res PathDiagResult
			if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &res); err != nil {
				return nil, fmt.Errorf("parse go_helper path result: %w", err)
			}
			if res.Hops == nil {
				res.Hops = []MTRHop{}
			}
			return &res, nil
		}
	}

	numFlag := ""
	if req.UseNumeric {
		numFlag = "-n"
	}

	var script string
	switch mode {
	case "ping":
		script = fmt.Sprintf(`
if command -v ping >/dev/null 2>&1; then
  echo "ENGINE=ping"
  if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
    ping -c %d -W 2000 %s %s 2>&1
  else
    ping -c %d -W 2 %s %s 2>&1
  fi
else
  echo "ERROR: ping not found" >&2
  exit 127
fi
`, count, numFlag, shellQuote(target), count, numFlag, shellQuote(target))

	case "mtr":
		script = fmt.Sprintf(`
if command -v mtr >/dev/null 2>&1; then
  echo "ENGINE=mtr"
  mtr -r -w -c %d -m %d %s %s 2>&1
elif command -v traceroute >/dev/null 2>&1; then
  echo "ENGINE=traceroute"
  traceroute -m %d -w 2 %s %s 2>&1
elif command -v tracepath >/dev/null 2>&1; then
  echo "ENGINE=tracepath"
  tracepath -m %d %s %s 2>&1
else
  echo "ENGINE=ping"
  ping -c %d -W 2 %s %s 2>&1
fi
`, count, maxHops, numFlag, shellQuote(target),
			maxHops, numFlag, shellQuote(target),
			maxHops, numFlag, shellQuote(target),
			count, numFlag, shellQuote(target))

	case "traceroute":
		script = fmt.Sprintf(`
if command -v traceroute >/dev/null 2>&1; then
  echo "ENGINE=traceroute"
  traceroute -m %d -w 2 %s %s 2>&1
elif command -v tracepath >/dev/null 2>&1; then
  echo "ENGINE=tracepath"
  tracepath -m %d %s %s 2>&1
elif command -v mtr >/dev/null 2>&1; then
  echo "ENGINE=mtr"
  mtr -r -w -c 3 -m %d %s %s 2>&1
else
  echo "ERROR: neither traceroute, tracepath, nor mtr found" >&2
  exit 127
fi
`, maxHops, numFlag, shellQuote(target),
			maxHops, numFlag, shellQuote(target),
			maxHops, numFlag, shellQuote(target))

	case "mtu":
		// Binary search Path MTU using DF bit (Linux: ping -M do, macOS: ping -D -W 2000); payload + 28 = IPv4 MTU
		script = fmt.Sprintf(`
if command -v ping >/dev/null 2>&1; then
  echo "ENGINE=ping_df"
  __is_mac=0
  if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then __is_mac=1; fi
  probe_df() {
    if [ "$__is_mac" = "1" ]; then
      ping -c 1 -W 1500 -D -s "$1" %s >/dev/null 2>&1
    else
      ping -c 1 -W 2 -M do -s "$1" %s >/dev/null 2>&1
    fi
  }
  lo=548
  hi=1472
  best=0
  if ! probe_df "$lo"; then
    echo "MTU_RESULT=0"
    ping -c 2 %s 2>&1 || true
    exit 0
  fi
  best=$lo
  if probe_df 1472; then
    best=1472
    if probe_df 8972; then
      best=8972
    fi
  else
    while [ $((hi - lo)) -gt 4 ]; do
      mid=$(( (lo + hi) / 2 ))
      if probe_df "$mid"; then
        best=$mid
        lo=$mid
        echo "PROBE payload=${mid} (MTU=$((mid+28))): OK"
      else
        hi=$mid
        echo "PROBE payload=${mid} (MTU=$((mid+28))): FRAG_NEEDED"
      fi
    done
  fi
  echo "MTU_RESULT=$((best + 28))"
elif command -v tracepath >/dev/null 2>&1; then
  echo "ENGINE=tracepath"
  tracepath -n %s 2>&1
else
  echo "ERROR: ping not found for Path MTU discovery" >&2
  exit 127
fi
`, shellQuote(target), shellQuote(target), shellQuote(target), shellQuote(target))

	default:
		return nil, fmt.Errorf("unsupported mode: %s (expected ping, mtr, traceroute, mtu)", mode)
	}

	stdout, stderr, _, runErr := m.sshMgr.ExecOutputWithSudo(pctx, host, script, false)
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("path diagnostic failed: %v (%s)", runErr, strings.TrimSpace(stderr))
	}

	lines := strings.Split(stdout, "\n")
	engine := mode
	if len(lines) > 0 && strings.HasPrefix(lines[0], "ENGINE=") {
		engine = strings.TrimSpace(strings.TrimPrefix(lines[0], "ENGINE="))
		lines = lines[1:]
	}
	rawOut := strings.TrimSpace(strings.Join(lines, "\n"))

	res := &PathDiagResult{
		Engine:    engine,
		Mode:      mode,
		Target:    target,
		RawOutput: rawOut,
		Hops:      []MTRHop{},
	}

	switch engine {
	case "ping":
		if m := pingLossRe.FindStringSubmatch(rawOut); len(m) == 2 {
			res.LossPct, _ = strconv.ParseFloat(m[1], 64)
			res.Reachable = res.LossPct < 100.0
		}
		if m := pingRttRe.FindStringSubmatch(rawOut); len(m) == 4 {
			res.MinMs, _ = strconv.ParseFloat(m[1], 64)
			res.AvgMs, _ = strconv.ParseFloat(m[2], 64)
			res.MaxMs, _ = strconv.ParseFloat(m[3], 64)
			res.Reachable = true
		}

	case "mtr":
		res.Hops = parseMTRReport(rawOut)
		if len(res.Hops) > 0 {
			last := res.Hops[len(res.Hops)-1]
			res.LossPct = last.LossPct
			res.AvgMs = last.AvgMs
			res.MinMs = last.BestMs
			res.MaxMs = last.WorstMs
			res.Reachable = last.LossPct < 100.0 && last.Host != "???"
		}

	case "traceroute":
		res.Hops = parseTraceroute(rawOut)
		if len(res.Hops) > 0 {
			last := res.Hops[len(res.Hops)-1]
			res.AvgMs = last.AvgMs
			res.Reachable = last.Host != "*" && last.Host != "???"
		}

	case "ping_df":
		for _, ln := range lines {
			if strings.HasPrefix(strings.TrimSpace(ln), "MTU_RESULT=") {
				v, _ := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(ln), "MTU_RESULT="))
				res.DiscoveredMTU = v
				res.Reachable = v > 0
			}
		}
	}
	return res, nil
}

func parseMTRReport(raw string) []MTRHop {
	var hops []MTRHop
	for _, ln := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(ln)
		if !strings.Contains(trim, "|--") {
			continue
		}
		parts := strings.SplitN(trim, "|--", 2)
		hopNumStr := strings.TrimSuffix(strings.TrimSpace(parts[0]), ".")
		hopNum, err := strconv.Atoi(hopNumStr)
		if err != nil {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) < 7 {
			continue
		}
		loss, _ := strconv.ParseFloat(strings.TrimSuffix(f[1], "%"), 64)
		sent, _ := strconv.Atoi(f[2])
		lastMs, _ := strconv.ParseFloat(f[3], 64)
		avgMs, _ := strconv.ParseFloat(f[4], 64)
		bestMs, _ := strconv.ParseFloat(f[5], 64)
		worstMs, _ := strconv.ParseFloat(f[6], 64)
		stdevMs := 0.0
		if len(f) > 7 {
			stdevMs, _ = strconv.ParseFloat(f[7], 64)
		}
		hops = append(hops, MTRHop{
			Hop:     hopNum,
			Host:    f[0],
			LossPct: loss,
			Sent:    sent,
			LastMs:  lastMs,
			AvgMs:   avgMs,
			BestMs:  bestMs,
			WorstMs: worstMs,
			StDevMs: stdevMs,
		})
	}
	return hops
}

func parseTraceroute(raw string) []MTRHop {
	var hops []MTRHop
	for _, ln := range strings.Split(raw, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		hopNum, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		host := f[1]
		var rtts []float64
		for i := 1; i < len(f)-1; i++ {
			if f[i+1] == "ms" {
				if v, e := strconv.ParseFloat(f[i], 64); e == nil {
					rtts = append(rtts, v)
				}
			}
		}
		avg, best, worst := 0.0, 0.0, 0.0
		if len(rtts) > 0 {
			best, worst = rtts[0], rtts[0]
			for _, v := range rtts {
				avg += v
				if v < best {
					best = v
				}
				if v > worst {
					worst = v
				}
			}
			avg = round2(avg / float64(len(rtts)))
		}
		loss := 0.0
		if host == "*" {
			loss = 100.0
		}
		hops = append(hops, MTRHop{
			Hop:     hopNum,
			Host:    host,
			LossPct: loss,
			Sent:    3,
			AvgMs:   avg,
			BestMs:  best,
			WorstMs: worst,
		})
	}
	return hops
}

// ---- 2. Kernel Netstack & Drop Inspector (Linux /proc + macOS netstat/sysctl zero-dependency!) ----

const kernelNetstackScript = `
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
  echo "===OS==="
  echo "darwin"
  echo "===DARWIN_IFACES==="
  netstat -ibn 2>/dev/null || true
  echo "===DARWIN_TCP_STATS==="
  netstat -s -p tcp 2>/dev/null || true
  echo "===DARWIN_UDP_STATS==="
  netstat -s -p udp 2>/dev/null || true
  echo "===SYSCTL==="
  for k in \
    kern.ipc.somaxconn \
    net.inet.ip.forwarding \
    net.inet.ip.portrange.first \
    net.inet.ip.portrange.last \
    net.inet.tcp.msl \
    net.inet.tcp.delayed_ack \
    net.inet.tcp.sendspace \
    net.inet.tcp.recvspace \
    kern.maxfiles; do
    v=$(sysctl -n "$k" 2>/dev/null || true)
    if [ -n "$v" ]; then
      printf '%s=%s\n' "$k" "$v"
    fi
  done
  exit 0
fi
echo "===PROC_DEV==="
cat /proc/net/dev 2>/dev/null || true
echo "===PROC_SNMP==="
cat /proc/net/snmp 2>/dev/null || true
echo "===PROC_NETSTAT==="
cat /proc/net/netstat 2>/dev/null || true
echo "===CONNTRACK==="
if [ -r /proc/sys/net/netfilter/nf_conntrack_count ]; then
  echo "COUNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)"
  echo "MAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"
fi
echo "===SYSCTL==="
for k in \
  net.core.somaxconn \
  net.core.netdev_max_backlog \
  net.ipv4.tcp_max_syn_backlog \
  net.ipv4.ip_local_port_range \
  net.ipv4.tcp_tw_reuse \
  net.ipv4.tcp_fin_timeout \
  net.ipv4.tcp_congestion_control \
  net.ipv4.ip_forward \
  net.ipv4.tcp_syncookies; do
  p="/proc/sys/$(echo "$k" | tr '.' '/')"
  if [ -r "$p" ]; then
    v=$(tr '\t' ' ' < "$p" 2>/dev/null)
    printf '%s=%s\n' "$k" "$v"
  fi
done
`

func (m *Manager) InspectKernelNetstack(ctx context.Context, host *model.Host, lang string, useSudo bool) (*KernelNetstackResult, error) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, kernelNetstackScript, useSudo)
	if (err != nil || strings.TrimSpace(stdout) == "") && useSudo {
		// Linux /proc/net/* and macOS netstat/sysctl do not require root; gracefully fall back when sudo fails
		stdout, stderr, _, err = m.sshMgr.ExecOutputWithSudo(pctx, host, kernelNetstackScript, false)
	}
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("inspect kernel netstack failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	res := ParseKernelNetstack(stdout, lang)
	res.HostID = host.ID
	res.HostName = host.Name
	res.CollectedAt = time.Now().UTC()
	return res, nil
}

// ParseKernelNetstack parses Linux (/proc/net/*, conntrack, sysctl) or macOS (netstat -ibn/-s, sysctl).
func ParseKernelNetstack(raw string, lang string) *KernelNetstackResult {
	sec := splitDebugSections(raw)
	res := &KernelNetstackResult{
		Engine:     "procfs",
		Interfaces: []KernelInterfaceCounter{},
		TCPStats:   make(map[string]int64),
		UDPStats:   make(map[string]int64),
		Sysctl:     parseKVLines(sec["SYSCTL"]),
		Alerts:     []KernelMetricAlert{},
	}

	if strings.EqualFold(strings.TrimSpace(sec["OS"]), "darwin") {
		res.Engine = "darwin_netstat+sysctl"
		parseDarwinKernelNetstack(sec, res, lang)
		return res
	}

	// Parse /proc/net/dev
	for _, ln := range strings.Split(sec["PROC_DEV"], "\n") {
		name, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 16 {
			continue
		}
		rxB, _ := strconv.ParseUint(f[0], 10, 64)
		rxP, _ := strconv.ParseUint(f[1], 10, 64)
		rxE, _ := strconv.ParseUint(f[2], 10, 64)
		rxD, _ := strconv.ParseUint(f[3], 10, 64)
		txB, _ := strconv.ParseUint(f[8], 10, 64)
		txP, _ := strconv.ParseUint(f[9], 10, 64)
		txE, _ := strconv.ParseUint(f[10], 10, 64)
		txD, _ := strconv.ParseUint(f[11], 10, 64)
		iface := strings.TrimSpace(name)
		res.Interfaces = append(res.Interfaces, KernelInterfaceCounter{
			Name:      iface,
			RxBytes:   rxB,
			RxPackets: rxP,
			RxErrs:    rxE,
			RxDrop:    rxD,
			TxBytes:   txB,
			TxPackets: txP,
			TxErrs:    txE,
			TxDrop:    txD,
		})
		if rxE > 0 || txE > 0 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "warn",
				Category: "NIC",
				Metric:   iface + " errors",
				Value:    fmt.Sprintf("RX:%d TX:%d", rxE, txE),
				Message:  i18n.L(lang, "网卡存在收发错误计数，请检查网线/光模块或驱动状态", "NIC has RX/TX error counters; check physical link or driver"),
			})
		}
		if rxD > 1000 || txD > 1000 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "warn",
				Category: "NIC",
				Metric:   iface + " drops",
				Value:    fmt.Sprintf("RX:%d TX:%d", rxD, txD),
				Message:  i18n.L(lang, "网卡丢包较高，建议检查 ring buffer (ethtool -g) 及 netdev_max_backlog", "Elevated NIC packet drops; check ring buffer and netdev_max_backlog"),
			})
		}
	}

	// Parse paired header/value lines from /proc/net/snmp and /proc/net/netstat
	parsePaired := func(text string) {
		lines := strings.Split(text, "\n")
		for i := 0; i+1 < len(lines); i += 2 {
			hPrefix, hRest, ok1 := strings.Cut(lines[i], ":")
			vPrefix, vRest, ok2 := strings.Cut(lines[i+1], ":")
			if !ok1 || !ok2 || hPrefix != vPrefix {
				continue
			}
			keys := strings.Fields(hRest)
			vals := strings.Fields(vRest)
			n := minInt(len(keys), len(vals))
			for j := 0; j < n; j++ {
				iv, err := strconv.ParseInt(vals[j], 10, 64)
				if err != nil {
					continue
				}
				switch strings.TrimSpace(hPrefix) {
				case "Tcp", "TcpExt":
					res.TCPStats[keys[j]] = iv
				case "Udp", "UdpLite":
					res.UDPStats[keys[j]] = iv
				}
			}
		}
	}
	parsePaired(sec["PROC_SNMP"])
	parsePaired(sec["PROC_NETSTAT"])

	// Conntrack utilization
	ct := parseKVLines(sec["CONNTRACK"])
	res.ConntrackCount, _ = strconv.ParseInt(ct["COUNT"], 10, 64)
	res.ConntrackMax, _ = strconv.ParseInt(ct["MAX"], 10, 64)
	if res.ConntrackMax > 0 {
		res.Engine = "procfs+conntrack"
		res.ConntrackPct = round2(float64(res.ConntrackCount) * 100.0 / float64(res.ConntrackMax))
		if res.ConntrackPct >= 80 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "danger",
				Category: "Conntrack",
				Metric:   "nf_conntrack",
				Value:    fmt.Sprintf("%d / %d (%.1f%%)", res.ConntrackCount, res.ConntrackMax, res.ConntrackPct),
				Message:  i18n.L(lang, "连接跟踪表使用率超过 80%，满载后将直接丢弃新建连接！建议调大 nf_conntrack_max", "Conntrack table >80% full; new connections will be dropped at 100%. Increase nf_conntrack_max."),
			})
		}
	}

	// Evaluate key TCP kernel drop counters
	if ov := res.TCPStats["ListenOverflows"]; ov > 0 {
		res.Alerts = append(res.Alerts, KernelMetricAlert{
			Severity: "danger",
			Category: "TCP",
			Metric:   "ListenOverflows",
			Value:    strconv.FormatInt(ov, 10),
			Message:  i18n.L(lang, "检测到全连接队列溢出（Accept Queue Overflow），请调大 net.core.somaxconn 与应用 backlog", "TCP accept queue overflows detected; increase net.core.somaxconn and app listen backlog"),
		})
	}
	if ld := res.TCPStats["ListenDrops"]; ld > 0 {
		res.Alerts = append(res.Alerts, KernelMetricAlert{
			Severity: "warn",
			Category: "TCP",
			Metric:   "ListenDrops",
			Value:    strconv.FormatInt(ld, 10),
			Message:  i18n.L(lang, "监听队列存在 SYN/全连接丢包，建议排查高并发突发连接或服务 accept 阻塞", "TCP listen queue drops detected; check connection bursts or slow accept()"),
		})
	}
	if re, outSeg := res.TCPStats["RetransSegs"], res.TCPStats["OutSegs"]; outSeg > 1000 && re > 0 {
		pct := float64(re) * 100.0 / float64(outSeg)
		if pct >= 2.0 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "warn",
				Category: "TCP",
				Metric:   "RetransRate",
				Value:    fmt.Sprintf("%.2f%% (%d/%d)", pct, re, outSeg),
				Message:  i18n.L(lang, "主机累计 TCP 重传率偏高，建议结合 MTR 和抓包排查链路丢包", "Cumulative TCP retransmission rate is elevated; verify link quality with MTR/capture"),
			})
		}
	}
	if uErr := res.UDPStats["RcvbufErrors"]; uErr > 0 {
		res.Alerts = append(res.Alerts, KernelMetricAlert{
			Severity: "warn",
			Category: "UDP",
			Metric:   "RcvbufErrors",
			Value:    strconv.FormatInt(uErr, 10),
			Message:  i18n.L(lang, "UDP 接收缓冲区溢出丢包，建议调大 net.core.rmem_max", "UDP receive buffer overflows detected; consider increasing net.core.rmem_max"),
		})
	}
	return res
}

func parseDarwinKernelNetstack(sec map[string]string, res *KernelNetstackResult, lang string) {
	// 1. Parse `netstat -ibn` (<Link#N> rows give exact per-interface L2 byte/packet/error counters)
	seen := map[string]bool{}
	for _, ln := range strings.Split(sec["DARWIN_IFACES"], "\n") {
		f := strings.Fields(ln)
		if len(f) < 10 || !strings.HasPrefix(f[2], "<Link#") {
			continue
		}
		name := strings.TrimSuffix(f[0], "*")
		if seen[name] {
			continue
		}
		seen[name] = true
		n := len(f)
		// Trailing columns: Ipkts(n-7), Ierrs(n-6), Ibytes(n-5), Opkts(n-4), Oerrs(n-3), Obytes(n-2), Coll(n-1)
		rxP, _ := strconv.ParseUint(f[n-7], 10, 64)
		rxE, _ := strconv.ParseUint(f[n-6], 10, 64)
		rxB, _ := strconv.ParseUint(f[n-5], 10, 64)
		txP, _ := strconv.ParseUint(f[n-4], 10, 64)
		txE, _ := strconv.ParseUint(f[n-3], 10, 64)
		txB, _ := strconv.ParseUint(f[n-2], 10, 64)
		res.Interfaces = append(res.Interfaces, KernelInterfaceCounter{
			Name:      name,
			RxBytes:   rxB,
			RxPackets: rxP,
			RxErrs:    rxE,
			TxBytes:   txB,
			TxPackets: txP,
			TxErrs:    txE,
		})
		if rxE > 0 || txE > 0 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "warn",
				Category: "NIC",
				Metric:   name + " errors",
				Value:    fmt.Sprintf("RX:%d TX:%d", rxE, txE),
				Message:  i18n.L(lang, "网卡存在收发错误计数，请检查网线/Wi-Fi 链路或驱动状态", "NIC has RX/TX error counters; check physical link or driver"),
			})
		}
	}

	// 2. Parse `netstat -s -p tcp`
	for _, ln := range strings.Split(sec["DARWIN_TCP_STATS"], "\n") {
		trim := strings.TrimSpace(ln)
		f := strings.Fields(trim)
		if len(f) < 2 {
			continue
		}
		val, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		low := strings.ToLower(trim)
		switch {
		case strings.HasSuffix(low, "packets sent") || strings.HasSuffix(low, "packet sent"):
			res.TCPStats["OutSegs"] = val
		case strings.HasSuffix(low, "packets received") || strings.HasSuffix(low, "packet received"):
			res.TCPStats["InSegs"] = val
		case strings.Contains(low, "retransmitted"):
			res.TCPStats["RetransSegs"] += val
		case strings.Contains(low, "listen queue overflows"):
			res.TCPStats["ListenOverflows"] = val
		case strings.Contains(low, "dropped due to low memory"):
			res.TCPStats["ListenDrops"] += val
		case strings.Contains(low, "bad checksum"):
			res.TCPStats["InCsumErrors"] += val
		case strings.Contains(low, "connection requests"):
			res.TCPStats["ActiveOpens"] = val
		case strings.Contains(low, "connection accepts"):
			res.TCPStats["PassiveOpens"] = val
		case strings.Contains(low, "connections established"):
			res.TCPStats["CurrEstab"] = val
		}
	}

	// 3. Parse `netstat -s -p udp`
	for _, ln := range strings.Split(sec["DARWIN_UDP_STATS"], "\n") {
		trim := strings.TrimSpace(ln)
		f := strings.Fields(trim)
		if len(f) < 2 {
			continue
		}
		val, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		low := strings.ToLower(trim)
		switch {
		case strings.HasSuffix(low, "datagrams received"):
			res.UDPStats["InDatagrams"] = val
		case strings.HasSuffix(low, "datagrams output"):
			res.UDPStats["OutDatagrams"] = val
		case strings.Contains(low, "dropped due to no socket"):
			res.UDPStats["NoPorts"] = val
		case strings.Contains(low, "dropped due to full socket buffers"):
			res.UDPStats["RcvbufErrors"] = val
		case strings.Contains(low, "with bad checksum"):
			res.UDPStats["InErrors"] += val
		}
	}

	// 4. Evaluate macOS kernel alerts
	if ov := res.TCPStats["ListenOverflows"]; ov > 0 {
		res.Alerts = append(res.Alerts, KernelMetricAlert{
			Severity: "danger",
			Category: "TCP",
			Metric:   "ListenOverflows",
			Value:    strconv.FormatInt(ov, 10),
			Message:  i18n.L(lang, "检测到监听队列溢出，建议调大 kern.ipc.somaxconn 与应用 backlog", "TCP listen queue overflows detected; increase kern.ipc.somaxconn and app backlog"),
		})
	}
	if re, outSeg := res.TCPStats["RetransSegs"], res.TCPStats["OutSegs"]; outSeg > 1000 && re > 0 {
		pct := float64(re) * 100.0 / float64(outSeg)
		if pct >= 2.0 {
			res.Alerts = append(res.Alerts, KernelMetricAlert{
				Severity: "warn",
				Category: "TCP",
				Metric:   "RetransRate",
				Value:    fmt.Sprintf("%.2f%% (%d/%d)", pct, re, outSeg),
				Message:  i18n.L(lang, "主机累计 TCP 重传率偏高，建议结合 MTR 和抓包排查链路丢包", "Cumulative TCP retransmission rate is elevated; verify link quality with MTR/capture"),
			})
		}
	}
	if uErr := res.UDPStats["RcvbufErrors"]; uErr > 0 {
		res.Alerts = append(res.Alerts, KernelMetricAlert{
			Severity: "warn",
			Category: "UDP",
			Metric:   "RcvbufErrors",
			Value:    strconv.FormatInt(uErr, 10),
			Message:  i18n.L(lang, "UDP 接收缓冲区溢出丢包，建议调大 net.inet.udp.recvspace", "UDP receive buffer overflows detected; consider increasing net.inet.udp.recvspace"),
		})
	}
}

// ---- 3. Node-to-Node Bandwidth Test (embedded Go TCP helper -> iperf3 fallback) ----

func (m *Manager) RunBandwidthTest(ctx context.Context, clientHost, serverHost *model.Host, req BandwidthTestRequest) (*BandwidthTestResult, error) {
	if clientHost.ID == serverHost.ID {
		return nil, fmt.Errorf("client and server hosts must be different")
	}
	port := req.Port
	if port <= 0 || port > 65535 {
		port = 15201
	}
	dur := req.DurationSec
	if dur <= 0 {
		dur = 5
	}
	if dur > 30 {
		dur = 30
	}
	streams := req.Streams
	if streams <= 0 {
		streams = 1
	}
	if streams > 8 {
		streams = 8
	}

	tctx, cancel := context.WithTimeout(ctx, time.Duration(dur+25)*time.Second)
	defer cancel()

	res := &BandwidthTestResult{
		ClientHostID:   clientHost.ID,
		ClientHostName: clientHost.Name,
		ServerHostID:   serverHost.ID,
		ServerHostName: serverHost.Name,
		Port:           port,
	}

	// Priority 1: Embedded pure-Go multi-stream TCP throughput helper (zero iperf3/python3 dependency)
	srvHelper, _, errS := m.EnsureRemoteHelper(tctx, serverHost)
	cliHelper, _, errC := m.EnsureRemoteHelper(tctx, clientHost)
	if errS == nil && errC == nil && srvHelper != "" && cliHelper != "" {
		res.Engine = "go_tcp"
		revArg := "0"
		if req.Reverse {
			revArg = "1"
		}
		srvCmd := fmt.Sprintf("%s bwsrv %d %d %s", shellQuote(srvHelper), port, dur, revArg)
		go func() {
			_, _, _, _ = m.sshMgr.ExecOutputWithSudo(tctx, serverHost, srvCmd, false)
		}()
		time.Sleep(600 * time.Millisecond)

		cliCmd := fmt.Sprintf("%s bwcli %s %d %d %d %s",
			shellQuote(cliHelper), shellQuote(serverHost.Host), port, dur, streams, revArg)
		stdout, stderr, _, cerr := m.sshMgr.ExecOutputWithSudo(tctx, clientHost, cliCmd, false)
		if cerr != nil && strings.TrimSpace(stdout) == "" {
			return nil, fmt.Errorf("bandwidth test failed: %v (%s)", cerr, strings.TrimSpace(stderr))
		}
		var goRes struct {
			DurationSec float64 `json:"durationSec"`
			BytesSent   int64   `json:"bytesSent"`
			Mbps        float64 `json:"mbps"`
			Error       string  `json:"error"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &goRes); err != nil {
			return nil, fmt.Errorf("parse go_tcp bandwidth result: %w (raw=%s)", err, stdout)
		}
		res.DurationSec = goRes.DurationSec
		res.BytesSent = goRes.BytesSent
		res.Mbps = goRes.Mbps
		res.Error = goRes.Error
		return res, nil
	}

	// Fallback (exotic architectures without embedded Go helper): iperf3
	chkCmd := `command -v iperf3 >/dev/null 2>&1 && echo IPERF3 || echo NONE`
	c1, _, _, err1 := m.sshMgr.ExecOutputWithSudo(ctx, clientHost, chkCmd, false)
	c2, _, _, err2 := m.sshMgr.ExecOutputWithSudo(ctx, serverHost, chkCmd, false)
	if err1 != nil {
		return nil, fmt.Errorf("connect client %s: %w", clientHost.Name, err1)
	}
	if err2 != nil {
		return nil, fmt.Errorf("connect server %s: %w", serverHost.Name, err2)
	}
	if strings.TrimSpace(c1) != "IPERF3" || strings.TrimSpace(c2) != "IPERF3" {
		return nil, fmt.Errorf("both hosts need embedded Go helper or iperf3 for bandwidth testing (client=%s, server=%s)", strings.TrimSpace(c1), strings.TrimSpace(c2))
	}

	res.Engine = "iperf3"
	srvCmd := fmt.Sprintf("timeout %d iperf3 -s -1 -p %d >/dev/null 2>&1", dur+12, port)
	srvDone := make(chan error, 1)
	go func() {
		_, _, _, e := m.sshMgr.ExecOutputWithSudo(tctx, serverHost, srvCmd, false)
		srvDone <- e
	}()
	time.Sleep(700 * time.Millisecond)

	revFlag := ""
	if req.Reverse {
		revFlag = "-R"
	}
	cliCmd := fmt.Sprintf("iperf3 -c %s -p %d -t %d -P %d %s -J", shellQuote(serverHost.Host), port, dur, streams, revFlag)
	stdout, stderr, _, cerr := m.sshMgr.ExecOutputWithSudo(tctx, clientHost, cliCmd, false)
	res.RawOutput = stdout
	if cerr != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("iperf3 client failed: %v (%s)", cerr, strings.TrimSpace(stderr))
	}
	var parsed struct {
		End struct {
			SumSent struct {
				Seconds       float64 `json:"seconds"`
				Bytes         int64   `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
				Retransmits   int     `json:"retransmits"`
			} `json:"sum_sent"`
			SumReceived struct {
				Seconds       float64 `json:"seconds"`
				Bytes         int64   `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil {
		return nil, fmt.Errorf("parse iperf3 JSON: %w", err)
	}
	if parsed.Error != "" {
		res.Error = parsed.Error
	}
	res.DurationSec = round2(parsed.End.SumSent.Seconds)
	res.BytesSent = parsed.End.SumSent.Bytes
	res.Mbps = round2(parsed.End.SumSent.BitsPerSecond / 1_000_000.0)
	if res.Mbps == 0 && parsed.End.SumReceived.BitsPerSecond > 0 {
		res.Mbps = round2(parsed.End.SumReceived.BitsPerSecond / 1_000_000.0)
		res.BytesSent = parsed.End.SumReceived.Bytes
	}
	res.Retransmits = parsed.End.SumSent.Retransmits
	return res, nil
}
