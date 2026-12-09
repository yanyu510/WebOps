package monitor

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
	"webops/internal/sshmgr"
)

// Single-roundtrip POSIX/Linux probe script compatible with GNU/Linux & Alpine/BusyBox.
const linuxProbeScript = `echo "===SYS==="
uname -sr 2>/dev/null || true
if [ -f /etc/os-release ]; then grep '^PRETTY_NAME=' /etc/os-release | head -n1 | cut -d= -f2- | tr -d '"'; else uname -s; fi
grep -m1 '^model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^[ \t]*//' || true
nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1
echo "===STAT==="
head -n1 /proc/stat 2>/dev/null || true
echo "===LOAD==="
cat /proc/loadavg 2>/dev/null || true
echo "===UPTIME==="
cat /proc/uptime 2>/dev/null || true
echo "===MEM==="
cat /proc/meminfo 2>/dev/null || true
echo "===NET==="
cat /proc/net/dev 2>/dev/null || true
echo "===DISK==="
df -k -P 2>/dev/null || true
echo "===PROC==="
ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 11 || ps -o pid,user,comm 2>/dev/null | head -n 11 || true
echo "===GPU==="
if command -v nvidia-smi >/dev/null 2>&1; then
  nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit --format=csv,noheader,nounits 2>/dev/null || true
fi
`

type SSHCollector struct {
	sshMgr *sshmgr.Manager
}

func NewSSHCollector(mgr *sshmgr.Manager) *SSHCollector {
	return &SSHCollector{sshMgr: mgr}
}

func (c *SSHCollector) Collect(ctx context.Context, host *model.Host) (*RawSnapshot, error) {
	tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	out, stderr, _, err := c.sshMgr.ExecOutput(tctx, host, linuxProbeScript)
	if err != nil {
		if strings.TrimSpace(stderr) != "" {
			return nil, fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr))
		}
		return nil, err
	}

	return ParseLinuxProbeOutput(out, time.Now().UTC()), nil
}

func ParseLinuxProbeOutput(raw string, ts time.Time) *RawSnapshot {
	snap := &RawSnapshot{
		Timestamp: ts,
	}

	sections := splitSections(raw)

	// SYS
	if lines := nonEmptyLines(sections["SYS"]); len(lines) > 0 {
		snap.SysInfo.KernelInfo = lines[0]
		if len(lines) > 1 {
			snap.SysInfo.OSInfo = lines[1]
		}
		if len(lines) > 2 {
			// If cpuinfo model name was blank, last line is nproc
			if n, err := strconv.Atoi(lines[len(lines)-1]); err == nil && n > 0 {
				snap.SysInfo.CPUCores = n
			}
			if len(lines) >= 4 {
				snap.SysInfo.CPUModel = lines[2]
			}
		}
	}

	// STAT (/proc/stat first line: cpu user nice system idle iowait irq softirq steal ...)
	if lines := nonEmptyLines(sections["STAT"]); len(lines) > 0 {
		fields := strings.Fields(lines[0])
		if len(fields) >= 5 && fields[0] == "cpu" {
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle + iowait
					idle += v
				}
			}
			snap.CPU = CPUTicks{Total: total, Idle: idle}
		}
	}

	// LOAD
	if lines := nonEmptyLines(sections["LOAD"]); len(lines) > 0 {
		fields := strings.Fields(lines[0])
		if len(fields) >= 3 {
			snap.Load1, _ = strconv.ParseFloat(fields[0], 64)
			snap.Load5, _ = strconv.ParseFloat(fields[1], 64)
			snap.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	// UPTIME
	if lines := nonEmptyLines(sections["UPTIME"]); len(lines) > 0 {
		fields := strings.Fields(lines[0])
		if len(fields) >= 1 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil && f > 0 {
				snap.UptimeSeconds = uint64(f)
			}
		}
	}

	// MEM (/proc/meminfo in kB)
	memMap := map[string]uint64{}
	for _, line := range nonEmptyLines(sections["MEM"]) {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		valFields := strings.Fields(parts[1])
		if len(valFields) > 0 {
			if kb, err := strconv.ParseUint(valFields[0], 10, 64); err == nil {
				memMap[key] = kb * 1024
			}
		}
	}
	snap.MemTotalBytes = memMap["MemTotal"]
	snap.SysInfo.MemTotalBytes = snap.MemTotalBytes
	if avail, ok := memMap["MemAvailable"]; ok && snap.MemTotalBytes >= avail {
		snap.MemUsedBytes = snap.MemTotalBytes - avail
	} else {
		freeAll := memMap["MemFree"] + memMap["Buffers"] + memMap["Cached"]
		if snap.MemTotalBytes >= freeAll {
			snap.MemUsedBytes = snap.MemTotalBytes - freeAll
		}
	}
	snap.SwapTotal = memMap["SwapTotal"]
	if snap.SwapTotal >= memMap["SwapFree"] {
		snap.SwapUsed = snap.SwapTotal - memMap["SwapFree"]
	}

	// NET (/proc/net/dev)
	for _, line := range nonEmptyLines(sections["NET"]) {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) >= 9 {
			rx, _ := strconv.ParseUint(fields[0], 10, 64)
			tx, _ := strconv.ParseUint(fields[8], 10, 64)
			snap.Net.RxBytes += rx
			snap.Net.TxBytes += tx
		}
	}

	// DISK (df -k -P)
	seenDevs := map[string]struct{}{}
	for i, line := range nonEmptyLines(sections["DISK"]) {
		if i == 0 && strings.HasPrefix(strings.ToLower(line), "filesystem") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		dev := fields[0]
		mount := fields[5]
		if dev == "tmpfs" || dev == "devtmpfs" || dev == "udev" || dev == "shm" || dev == "none" ||
			strings.HasPrefix(mount, "/proc") || strings.HasPrefix(mount, "/sys") || strings.HasPrefix(mount, "/dev") ||
			strings.HasPrefix(mount, "/run") || strings.HasPrefix(mount, "/etc/") {
			continue
		}
		totalKB, err1 := strconv.ParseUint(fields[1], 10, 64)
		usedKB, err2 := strconv.ParseUint(fields[2], 10, 64)
		if err1 != nil || err2 != nil || totalKB == 0 {
			continue
		}
		totalB := totalKB * 1024
		usedB := usedKB * 1024
		pct := float64(usedB) / float64(totalB) * 100
		snap.Mounts = append(snap.Mounts, model.DiskMount{
			Device:     dev,
			MountPoint: mount,
			TotalBytes: totalB,
			UsedBytes:  usedB,
			UsedPct:    pct,
		})
		// Deduplicate device totals (containers often bind-mount same underlying fs)
		if _, dup := seenDevs[dev]; !dup {
			seenDevs[dev] = struct{}{}
			snap.DiskTotal += totalB
			snap.DiskUsed += usedB
		}
	}

	// PROC
	for i, line := range nonEmptyLines(sections["PROC"]) {
		if i == 0 && strings.Contains(strings.ToUpper(line), "PID") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			pid, _ := strconv.Atoi(fields[0])
			cpuPct, _ := strconv.ParseFloat(fields[2], 64)
			memPct, _ := strconv.ParseFloat(fields[3], 64)
			snap.TopProcesses = append(snap.TopProcesses, model.ProcessInfo{
				PID:     pid,
				User:    fields[1],
				CPUPct:  cpuPct,
				MemPct:  memPct,
				Command: strings.Join(fields[4:], " "),
			})
		} else if len(fields) >= 3 {
			// BusyBox ps fallback
			pid, _ := strconv.Atoi(fields[0])
			snap.TopProcesses = append(snap.TopProcesses, model.ProcessInfo{
				PID:     pid,
				User:    fields[1],
				Command: strings.Join(fields[2:], " "),
			})
		}
	}

	// GPU (nvidia-smi CSV)
	for _, line := range nonEmptyLines(sections["GPU"]) {
		parts := strings.Split(line, ",")
		if len(parts) < 6 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		gpu := model.GPUMetric{
			Index:       idx,
			Name:        strings.TrimSpace(parts[1]),
			UtilPercent: parseFloatSafe(parts[2]),
			MemUsedMB:   parseFloatSafe(parts[3]),
			MemTotalMB:  parseFloatSafe(parts[4]),
			TempC:       parseFloatSafe(parts[5]),
		}
		if len(parts) > 6 {
			gpu.PowerW = parseFloatSafe(parts[6])
		}
		if len(parts) > 7 {
			gpu.PowerLimitW = parseFloatSafe(parts[7])
		}
		snap.GPUs = append(snap.GPUs, gpu)
	}
	snap.SysInfo.GPUCount = len(snap.GPUs)

	return snap
}

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	var curKey string
	var buf strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			if curKey != "" {
				out[curKey] = buf.String()
				buf.Reset()
			}
			curKey = strings.Trim(trimmed, "=")
			continue
		}
		if curKey != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if curKey != "" {
		out[curKey] = buf.String()
	}
	return out
}

func nonEmptyLines(s string) []string {
	var res []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			res = append(res, t)
		}
	}
	return res
}

func parseFloatSafe(s string) float64 {
	s = strings.TrimSpace(s)
	v, _ := strconv.ParseFloat(s, 64)
	return v
}
