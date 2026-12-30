package monitor

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

// PerfDiagnostics provides agentless online high-CPU, Flame Graph, and high-memory / leak diagnostics over SSH.
type PerfDiagnostics struct {
	sshMgr *sshmgr.Manager
}

func NewPerfDiagnostics(sshMgr *sshmgr.Manager) *PerfDiagnostics {
	return &PerfDiagnostics{sshMgr: sshMgr}
}

// ---------- Data Models ----------

type CPUBreakdown struct {
	TotalPct   float64 `json:"totalPct"`
	UserPct    float64 `json:"userPct"`
	SysPct     float64 `json:"sysPct"`
	IOWaitPct  float64 `json:"iowaitPct"`
	IRQPct     float64 `json:"irqPct"`
	SoftIRQPct float64 `json:"softirqPct"`
	StealPct   float64 `json:"stealPct"`
	IdlePct    float64 `json:"idlePct"`
}

type CoreCPUStat struct {
	Core     int     `json:"core"`
	TotalPct float64 `json:"totalPct"`
	UserPct  float64 `json:"userPct"`
	SysPct   float64 `json:"sysPct"`
	IOWait   float64 `json:"iowaitPct"`
}

type MemoryBreakdown struct {
	TotalBytes        uint64 `json:"totalBytes"`
	AvailableBytes    uint64 `json:"availableBytes"`
	UsedBytes         uint64 `json:"usedBytes"`
	AnonBytes         uint64 `json:"anonBytes"`
	CacheBytes        uint64 `json:"cacheBytes"`
	BuffersBytes      uint64 `json:"buffersBytes"`
	SlabBytes         uint64 `json:"slabBytes"`
	SReclaimableBytes uint64 `json:"sReclaimableBytes"`
	SUnreclaimBytes   uint64 `json:"sUnreclaimBytes"`
	ShmemBytes        uint64 `json:"shmemBytes"`
	SwapTotalBytes    uint64 `json:"swapTotalBytes"`
	SwapUsedBytes     uint64 `json:"swapUsedBytes"`
}

type OOMEvent struct {
	Timestamp string `json:"timestamp,omitempty"`
	Process   string `json:"process,omitempty"`
	PID       int    `json:"pid,omitempty"`
	RawLine   string `json:"rawLine"`
}

type PerfProcess struct {
	PID           int     `json:"pid"`
	PPID          int     `json:"ppid"`
	User          string  `json:"user"`
	Comm          string  `json:"comm"`
	State         string  `json:"state"`
	CPUPct        float64 `json:"cpuPct"`
	UserCPUPct    float64 `json:"userCpuPct"`
	SysCPUPct     float64 `json:"sysCpuPct"`
	MemPct        float64 `json:"memPct"`
	RSSBytes      uint64  `json:"rssBytes"`
	VSZBytes      uint64  `json:"vszBytes"`
	SwapBytes     uint64  `json:"swapBytes"`
	OOMScore      int     `json:"oomScore"`
	Threads       int     `json:"threads"`
	Nice          int     `json:"nice"`
	Runtime       string  `json:"runtime"` // java | go | python | node | mysql | redis | nginx | postgres | native
	ContainerID   string  `json:"containerId,omitempty"`
	ContainerName string  `json:"containerName,omitempty"`
	Cmdline       string  `json:"cmdline"`
}

type ProfilerToolsAvailability struct {
	Perf   bool `json:"perf"`
	Strace bool `json:"strace"`
	JStack bool `json:"jstack"`
	JStat  bool `json:"jstat"`
	JCmd   bool `json:"jcmd"`
	JMap   bool `json:"jmap"`
	AsProf bool `json:"asprof"`
	PySpy  bool `json:"pyspy"`
	Curl   bool `json:"curl"`
	Docker bool `json:"docker"`
}

type HostPerfOverview struct {
	HostID        string                    `json:"hostId"`
	HostName      string                    `json:"hostName"`
	OS            string                    `json:"os"`
	CPUCores      int                       `json:"cpuCores"`
	SampleSec     int                       `json:"sampleSec"`
	CPU           CPUBreakdown              `json:"cpu"`
	PerCore       []CoreCPUStat             `json:"perCore"`
	ContextSwSec  uint64                    `json:"contextSwSec"`
	ProcsRunning  int                       `json:"procsRunning"`
	ProcsBlocked  int                       `json:"procsBlocked"`
	Load1         float64                   `json:"load1"`
	Load5         float64                   `json:"load5"`
	Load15        float64                   `json:"load15"`
	Memory        MemoryBreakdown           `json:"memory"`
	OOMEvents     []OOMEvent                `json:"oomEvents"`
	Processes     []PerfProcess             `json:"processes"`
	Tools         ProfilerToolsAvailability `json:"tools"`
	Warnings      []string                  `json:"warnings"`
	CollectedAt   time.Time                 `json:"collectedAt"`
}

type PerfThread struct {
	TID        int     `json:"tid"`
	HexTID     string  `json:"hexTid"`
	Name       string  `json:"name"`
	State      string  `json:"state"`
	CPUPct     float64 `json:"cpuPct"`
	UserCPUPct float64 `json:"userCpuPct"`
	SysCPUPct  float64 `json:"sysCpuPct"`
	VolCtx     uint64  `json:"volCtx"`
	NonVolCtx  uint64  `json:"nonVolCtx"`
}

type ProcessMemRegion struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"` // heap | anon | stack | lib | deleted | file
	RSSKB          uint64 `json:"rssKb"`
	PSSKB          uint64 `json:"pssKb"`
	PrivateDirtyKB uint64 `json:"privateDirtyKb"`
	SwapKB         uint64 `json:"swapKb"`
	Count          int    `json:"count"`
}

type ProcessMemoryDetail struct {
	RSSKB          uint64             `json:"rssKb"`
	PSSKB          uint64             `json:"pssKb"`
	PrivateDirtyKB uint64             `json:"privateDirtyKb"`
	PrivateCleanKB uint64             `json:"privateCleanKb"`
	SharedDirtyKB  uint64             `json:"sharedDirtyKb"`
	AnonKB         uint64             `json:"anonKb"`
	ShmemKB        uint64             `json:"shmemKb"`
	SwapKB         uint64             `json:"swapKb"`
	VmPeakKB       uint64             `json:"vmPeakKb"`
	VmSizeKB       uint64             `json:"vmSizeKb"`
	VmHWMKB        uint64             `json:"vmHwmKb"`
	Regions        []ProcessMemRegion `json:"regions"`
}

type ProcessCgroupStats struct {
	CPUThrottledCount uint64 `json:"cpuThrottledCount"`
	CPUThrottledUsec  uint64 `json:"cpuThrottledUsec"`
	MemCurrentBytes   uint64 `json:"memCurrentBytes"`
	MemMaxBytes       uint64 `json:"memMaxBytes"`
	MemOOMKills       uint64 `json:"memOomKills"`
}

type ProcessDetailResult struct {
	HostID        string              `json:"hostId"`
	PID           int                 `json:"pid"`
	PPID          int                 `json:"ppid"`
	User          string              `json:"user"`
	Comm          string              `json:"comm"`
	State         string              `json:"state"`
	Nice          int                 `json:"nice"`
	Exe           string              `json:"exe,omitempty"`
	Cwd           string              `json:"cwd,omitempty"`
	Cmdline       string              `json:"cmdline"`
	Runtime       string              `json:"runtime"`
	ContainerID   string              `json:"containerId,omitempty"`
	ContainerName string              `json:"containerName,omitempty"`
	Wchan         string              `json:"wchan,omitempty"`
	ThreadCount   int                 `json:"threadCount"`
	OOMScore      int                 `json:"oomScore"`
	ReadBytes     uint64              `json:"readBytes"`
	WriteBytes    uint64              `json:"writeBytes"`
	FDCount       int                 `json:"fdCount"`
	FDLimit       string              `json:"fdLimit,omitempty"`
	FDByType      map[string]int      `json:"fdByType"`
	DeletedFiles  []string            `json:"deletedFiles"`
	Threads       []PerfThread        `json:"threads"`
	Memory        ProcessMemoryDetail `json:"memory"`
	Cgroup        ProcessCgroupStats  `json:"cgroup"`
	Warnings      []string            `json:"warnings"`
	CollectedAt   time.Time           `json:"collectedAt"`
}

type ProcessProfileRequest struct {
	Kind          string   `json:"kind" binding:"required"` // flame_perf | flame_jstack | flame_asprof | flame_pyspy | jstack | kernel_stack | strace | jstat | jmap_histo | jcmd_nmt | go_pprof_heap | go_pprof_goroutine
	DurationSec   int      `json:"durationSec,omitempty"`   // 1..15 (default 5)
	TID           int      `json:"tid,omitempty"`           // optional target thread ID
	HotHexTIDs    []string `json:"hotHexTids,omitempty"`    // optional hot Java nid=0x... for jstack highlight
	ContainerName string   `json:"containerName,omitempty"` // optional Docker container for jstack/jstat/jcmd
	PprofPort     int      `json:"pprofPort,omitempty"`     // localhost Go pprof port (1..65535)
	UseSudo       *bool    `json:"useSudo,omitempty"`
}

type ProcessProfileResult struct {
	Kind         string         `json:"kind"`
	PID          int            `json:"pid"`
	Engine       string         `json:"engine"`
	DurationMs   int64          `json:"durationMs"`
	TotalSamples int            `json:"totalSamples,omitempty"`
	Stacks       []FoldedStack  `json:"stacks,omitempty"`
	Hotspots     []FlameHotspot `json:"hotspots,omitempty"`
	Output       string         `json:"output"`
	Truncated    bool           `json:"truncated,omitempty"`
	Warnings     []string       `json:"warnings,omitempty"`
	CollectedAt  time.Time      `json:"collectedAt"`
}

type ProcessActionRequest struct {
	Action  string `json:"action" binding:"required"` // renice | signal
	Nice    *int   `json:"nice,omitempty"`            // -20..19
	Signal  string `json:"signal,omitempty"`          // TERM | HUP | USR1 | USR2 | KILL
	UseSudo *bool  `json:"useSudo,omitempty"`
}

type ProcessActionResult struct {
	OK      bool   `json:"ok"`
	Action  string `json:"action"`
	PID     int    `json:"pid"`
	Command string `json:"command"`
	Output  string `json:"output,omitempty"`
}

var (
	safeContainerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	oomKilledRe         = regexp.MustCompile(`(?i)killed process\s+(\d+)\s+\(([^)]+)\)`)
	cgroupContainerRe   = regexp.MustCompile(`(?:docker-|docker/|containerd-|cri-containerd-|libpod-)([0-9a-f]{12,64})`)
	protectedProcNames  = map[string]bool{
		"systemd": true, "init": true, "sshd": true, "dockerd": true,
		"containerd": true, "webops": true, "launchd": true,
	}
	validSignals = map[string]string{
		"TERM": "TERM", "SIGTERM": "TERM", "15": "TERM",
		"HUP": "HUP", "SIGHUP": "HUP", "1": "HUP",
		"USR1": "USR1", "SIGUSR1": "USR1", "10": "USR1",
		"USR2": "USR2", "SIGUSR2": "USR2", "12": "USR2",
		"KILL": "KILL", "SIGKILL": "KILL", "9": "KILL",
	}
)

// IsProtectedProcessName reports whether a process name is critical infrastructure protected from signals.
func IsProtectedProcessName(comm string) bool {
	return protectedProcNames[strings.ToLower(strings.TrimSpace(comm))]
}

func shellQuoteDiag(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---------- 1. Host CPU & Memory Overview Probe ----------

func buildPerfOverviewScript(sampleSec int) string {
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 5 {
		sampleSec = 5
	}
	return fmt.Sprintf(`
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
SAMPLE_SEC=%d
OS_NAME=$(uname -s 2>/dev/null || echo Linux)
echo "===META==="
echo "OS=$OS_NAME"
if [ "$OS_NAME" = "Linux" ]; then
  CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
  CLK=$(getconf CLK_TCK 2>/dev/null || echo 100)
  PAGESZ=$(getconf PAGESIZE 2>/dev/null || echo 4096)
  echo "CORES=$CORES"
  echo "CLK=$CLK"
  echo "PAGESZ=$PAGESZ"
  for t in perf strace jstack jstat jcmd jmap asprof py-spy curl docker; do
    if command -v "$t" >/dev/null 2>&1; then
      echo "TOOL_$t=1"
    else
      echo "TOOL_$t=0"
    fi
  done
  echo "===LOAD==="
  cat /proc/loadavg 2>/dev/null || true
  echo "===MEMINFO==="
  cat /proc/meminfo 2>/dev/null || true
  echo "===DOCKER_MAP==="
  if command -v docker >/dev/null 2>&1 && ( [ -S /var/run/docker.sock ] || systemctl is-active --quiet docker 2>/dev/null ); then
    docker ps --no-trunc --format '{{.ID}}	{{.Names}}' 2>/dev/null || true
  fi
  echo "===OOM==="
  (dmesg -T 2>/dev/null || dmesg 2>/dev/null || true) | grep -iE 'out of memory|killed process|oom-killer|oom_reaper' | tail -n 15 || true
  echo "===STAT1==="
  cat /proc/stat 2>/dev/null || true
  echo "===PSTAT1==="
  awk '
    FNR==1 {
      # handle spaces/parens inside comm using last )
      s = $0
      p1 = index(s, "(")
      p2 = 0
      for (i = length(s); i >= 1; i--) { if (substr(s, i, 1) == ")") { p2 = i; break } }
      if (p1 > 0 && p2 > p1) {
        pid = substr(s, 1, p1 - 2)
        rest = substr(s, p2 + 2)
        n = split(rest, a, " ")
        if (n >= 22) {
          print pid, a[12], a[13]
        }
      }
    }
  ' /proc/[0-9]*/stat 2>/dev/null || true
  sleep "$SAMPLE_SEC"
  echo "===STAT2==="
  cat /proc/stat 2>/dev/null || true
  echo "===PSTAT2==="
  awk '
    FNR==1 {
      s = $0
      p1 = index(s, "(")
      p2 = 0
      for (i = length(s); i >= 1; i--) { if (substr(s, i, 1) == ")") { p2 = i; break } }
      if (p1 > 0 && p2 > p1) {
        pid = substr(s, 1, p1 - 2)
        comm = substr(s, p1 + 1, p2 - p1 - 1)
        rest = substr(s, p2 + 2)
        n = split(rest, a, " ")
        if (n >= 22) {
          # pid state ppid utime stime nice threads vsize rss_pages comm
          printf "%%s\t%%s\t%%s\t%%s\t%%s\t%%s\t%%s\t%%s\t%%s\t%%s\n", pid, a[1], a[2], a[12], a[13], a[17], a[18], a[21], a[22], comm
        }
      }
    }
  ' /proc/[0-9]*/stat 2>/dev/null || true
  echo "===PEXTRA==="
  # Collect user, swap, oom_score, cgroup container hint, cmdline for top 100 processes by CPU or RSS
  ps -eo pid=,user=,pcpu=,rss= --sort=-pcpu 2>/dev/null | head -n 60 > /tmp/.wops_pids_$$ 2>/dev/null || true
  ps -eo pid=,user=,pcpu=,rss= --sort=-rss 2>/dev/null | head -n 60 >> /tmp/.wops_pids_$$ 2>/dev/null || true
  awk '!seen[$1]++ { print $1, $2 }' /tmp/.wops_pids_$$ 2>/dev/null | while read -r pid usr; do
    [ -d "/proc/$pid" ] || continue
    sw=$(awk '/^VmSwap:/ {print $2; exit}' "/proc/$pid/status" 2>/dev/null)
    oom=$(cat "/proc/$pid/oom_score" 2>/dev/null)
    cg=$(grep -m1 -oE '(docker-|docker/|containerd-|cri-containerd-|libpod-)[0-9a-f]{12,64}' "/proc/$pid/cgroup" 2>/dev/null | head -n1)
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-260)
    printf '%%s\t%%s\t%%s\t%%s\t%%s\t%%s\n' "$pid" "$usr" "${sw:-0}" "${oom:-0}" "$cg" "$cmd"
  done
  rm -f /tmp/.wops_pids_$$
else
  CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)
  MEMTOT=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  echo "CORES=$CORES"
  echo "MEMTOTAL=$MEMTOT"
  echo "===LOAD==="
  sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' || true
  echo "===DARWIN_TOP==="
  top -l 2 -n 45 -o cpu -stats pid,ppid,user,state,cpu,th,mem,command 2>/dev/null || true
  echo "===DARWIN_PS==="
  ps -axo pid=,ppid=,user=,state=,%%cpu=,%%mem=,rss=,vsz=,nice=,command= 2>/dev/null | sort -k5 -rn | head -n 80 || true
fi
`, sampleSec)
}

// InspectHostPerf collects a 1-3s differential CPU breakdown, Per-Core usage, memory breakdown,
// kernel OOM history, and real-time Top CPU/Memory processes.
func (p *PerfDiagnostics) InspectHostPerf(ctx context.Context, host *model.Host, sampleSec int, lang string, useSudo bool) (*HostPerfOverview, error) {
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 5 {
		sampleSec = 5
	}
	pctx, cancel := context.WithTimeout(ctx, time.Duration(sampleSec+22)*time.Second)
	defer cancel()

	stdout, stderr, _, err := p.sshMgr.ExecOutputWithSudo(pctx, host, buildPerfOverviewScript(sampleSec), useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe host performance failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return ParseHostPerfOverview(host.ID, host.Name, stdout, sampleSec, lang, useSudo, host.Username), nil
}

// ParseHostPerfOverview parses the SSH probe output into HostPerfOverview (exported for unit tests).
func ParseHostPerfOverview(hostID, hostName, raw string, sampleSec int, lang string, useSudo bool, sshUser string) *HostPerfOverview {
	sec := splitSections(raw)
	meta := make(map[string]string)
	for _, ln := range nonEmptyLines(sec["META"]) {
		if k, v, ok := strings.Cut(ln, "="); ok {
			meta[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	osName := meta["OS"]
	if osName == "" {
		osName = "Linux"
	}
	cores, _ := strconv.Atoi(meta["CORES"])
	if cores <= 0 {
		cores = 1
	}

	ov := &HostPerfOverview{
		HostID:      hostID,
		HostName:    hostName,
		OS:          osName,
		CPUCores:    cores,
		SampleSec:   sampleSec,
		PerCore:     []CoreCPUStat{},
		OOMEvents:   []OOMEvent{},
		Processes:   []PerfProcess{},
		Warnings:    []string{},
		CollectedAt: time.Now().UTC(),
		Tools: ProfilerToolsAvailability{
			Perf:   meta["TOOL_perf"] == "1",
			Strace: meta["TOOL_strace"] == "1",
			JStack: meta["TOOL_jstack"] == "1",
			JStat:  meta["TOOL_jstat"] == "1",
			JCmd:   meta["TOOL_jcmd"] == "1",
			JMap:   meta["TOOL_jmap"] == "1",
			AsProf: meta["TOOL_asprof"] == "1",
			PySpy:  meta["TOOL_py-spy"] == "1",
			Curl:   meta["TOOL_curl"] == "1",
			Docker: meta["TOOL_docker"] == "1",
		},
	}

	// Loadavg
	if lf := strings.Fields(sec["LOAD"]); len(lf) >= 3 {
		ov.Load1, _ = strconv.ParseFloat(lf[0], 64)
		ov.Load5, _ = strconv.ParseFloat(lf[1], 64)
		ov.Load15, _ = strconv.ParseFloat(lf[2], 64)
	}

	if !strings.EqualFold(osName, "Linux") {
		parseDarwinPerfOverview(ov, meta, sec, lang)
		return ov
	}

	clk, _ := strconv.ParseFloat(meta["CLK"], 64)
	if clk <= 0 {
		clk = 100
	}
	pageSz, _ := strconv.ParseUint(meta["PAGESZ"], 10, 64)
	if pageSz == 0 {
		pageSz = 4096
	}

	// Parse /proc/meminfo
	memKB := make(map[string]uint64)
	for _, ln := range nonEmptyLines(sec["MEMINFO"]) {
		k, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		if f := strings.Fields(rest); len(f) > 0 {
			if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
				memKB[strings.TrimSpace(k)] = v
			}
		}
	}
	ov.Memory = MemoryBreakdown{
		TotalBytes:        memKB["MemTotal"] * 1024,
		AvailableBytes:    memKB["MemAvailable"] * 1024,
		AnonBytes:         memKB["AnonPages"] * 1024,
		CacheBytes:        memKB["Cached"] * 1024,
		BuffersBytes:      memKB["Buffers"] * 1024,
		SlabBytes:         memKB["Slab"] * 1024,
		SReclaimableBytes: memKB["SReclaimable"] * 1024,
		SUnreclaimBytes:   memKB["SUnreclaim"] * 1024,
		ShmemBytes:        memKB["Shmem"] * 1024,
		SwapTotalBytes:    memKB["SwapTotal"] * 1024,
	}
	if memKB["MemTotal"] >= memKB["MemAvailable"] && memKB["MemAvailable"] > 0 {
		ov.Memory.UsedBytes = (memKB["MemTotal"] - memKB["MemAvailable"]) * 1024
	} else {
		freeAll := memKB["MemFree"] + memKB["Buffers"] + memKB["Cached"]
		if memKB["MemTotal"] >= freeAll {
			ov.Memory.UsedBytes = (memKB["MemTotal"] - freeAll) * 1024
		}
	}
	if memKB["SwapTotal"] >= memKB["SwapFree"] {
		ov.Memory.SwapUsedBytes = (memKB["SwapTotal"] - memKB["SwapFree"]) * 1024
	}

	// Parse Docker container ID -> name map (both 12-char and full 64-char)
	containerNames := make(map[string]string)
	for _, ln := range nonEmptyLines(sec["DOCKER_MAP"]) {
		parts := strings.SplitN(ln, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		cid := strings.TrimSpace(parts[0])
		cname := strings.TrimSpace(parts[1])
		if cid != "" && cname != "" {
			containerNames[cid] = cname
			if len(cid) >= 12 {
				containerNames[cid[:12]] = cname
			}
		}
	}

	// Parse kernel OOM events
	for _, ln := range nonEmptyLines(sec["OOM"]) {
		ev := OOMEvent{RawLine: ln}
		if strings.HasPrefix(ln, "[") {
			if end := strings.IndexByte(ln, ']'); end > 1 {
				ev.Timestamp = strings.TrimSpace(ln[1:end])
			}
		}
		if m := oomKilledRe.FindStringSubmatch(ln); len(m) == 3 {
			ev.PID, _ = strconv.Atoi(m[1])
			ev.Process = m[2]
		}
		ov.OOMEvents = append(ov.OOMEvents, ev)
	}

	// Parse /proc/stat differential (total CPU + per-core + ctxt/s + procs_running/blocked)
	s1 := parseProcStatSnap(sec["STAT1"])
	s2 := parseProcStatSnap(sec["STAT2"])
	ov.CPU = diffCPUBreakdown(s1.total, s2.total)
	if s2.ctxt >= s1.ctxt && sampleSec > 0 {
		ov.ContextSwSec = (s2.ctxt - s1.ctxt) / uint64(sampleSec)
	}
	ov.ProcsRunning = s2.procsRunning
	ov.ProcsBlocked = s2.procsBlocked

	var coreIDs []int
	for id := range s2.cores {
		coreIDs = append(coreIDs, id)
	}
	sort.Ints(coreIDs)
	for _, id := range coreIDs {
		bd := diffCPUBreakdown(s1.cores[id], s2.cores[id])
		ov.PerCore = append(ov.PerCore, CoreCPUStat{
			Core:     id,
			TotalPct: bd.TotalPct,
			UserPct:  bd.UserPct,
			SysPct:   bd.SysPct,
			IOWait:   bd.IOWaitPct,
		})
	}

	// Parse PSTAT1 (pid -> [utime, stime])
	prevProc := make(map[int][2]uint64)
	for _, ln := range nonEmptyLines(sec["PSTAT1"]) {
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		ut, _ := strconv.ParseUint(f[1], 10, 64)
		st, _ := strconv.ParseUint(f[2], 10, 64)
		prevProc[pid] = [2]uint64{ut, st}
	}

	// Parse PEXTRA (pid -> extra)
	type pExtra struct {
		user     string
		swapKB   uint64
		oomScore int
		cgMatch  string
		cmdline  string
	}
	extraMap := make(map[int]pExtra)
	for _, ln := range nonEmptyLines(sec["PEXTRA"]) {
		parts := strings.Split(ln, "\t")
		if len(parts) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		pe := pExtra{user: strings.TrimSpace(parts[1])}
		if len(parts) >= 3 {
			pe.swapKB, _ = strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		}
		if len(parts) >= 4 {
			pe.oomScore, _ = strconv.Atoi(strings.TrimSpace(parts[3]))
		}
		if len(parts) >= 5 {
			pe.cgMatch = strings.TrimSpace(parts[4])
		}
		if len(parts) >= 6 {
			pe.cmdline = strings.TrimSpace(parts[5])
		}
		extraMap[pid] = pe
	}

	// Build differential process list from PSTAT2
	denomTicks := clk * float64(sampleSec)
	if denomTicks <= 0 {
		denomTicks = 100
	}
	var procs []PerfProcess
	for _, ln := range nonEmptyLines(sec["PSTAT2"]) {
		parts := strings.Split(ln, "\t")
		if len(parts) < 10 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || pid <= 0 {
			continue
		}
		state := strings.TrimSpace(parts[1])
		ppid, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
		ut2, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
		st2, _ := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
		nice, _ := strconv.Atoi(strings.TrimSpace(parts[5]))
		threads, _ := strconv.Atoi(strings.TrimSpace(parts[6]))
		vsz, _ := strconv.ParseUint(strings.TrimSpace(parts[7]), 10, 64)
		rssPages, _ := strconv.ParseUint(strings.TrimSpace(parts[8]), 10, 64)
		comm := strings.TrimSpace(parts[9])

		var du, ds uint64
		if prev, ok := prevProc[pid]; ok {
			if ut2 >= prev[0] {
				du = ut2 - prev[0]
			}
			if st2 >= prev[1] {
				ds = st2 - prev[1]
			}
		}
		userPct := round1(float64(du) * 100.0 / denomTicks)
		sysPct := round1(float64(ds) * 100.0 / denomTicks)
		cpuPct := round1(userPct + sysPct)

		rssBytes := rssPages * pageSz
		memPct := 0.0
		if ov.Memory.TotalBytes > 0 {
			memPct = round1(float64(rssBytes) * 100.0 / float64(ov.Memory.TotalBytes))
		}

		pe := extraMap[pid]
		cmdline := pe.cmdline
		if cmdline == "" {
			cmdline = comm
		}
		cid, cname := resolveContainerFromCG(pe.cgMatch, containerNames)

		procs = append(procs, PerfProcess{
			PID:           pid,
			PPID:          ppid,
			User:          pe.user,
			Comm:          comm,
			State:         state,
			CPUPct:        cpuPct,
			UserCPUPct:    userPct,
			SysCPUPct:     sysPct,
			MemPct:        memPct,
			RSSBytes:      rssBytes,
			VSZBytes:      vsz,
			SwapBytes:     pe.swapKB * 1024,
			OOMScore:      pe.oomScore,
			Threads:       threads,
			Nice:          nice,
			Runtime:       detectProcessRuntime(comm, cmdline),
			ContainerID:   cid,
			ContainerName: cname,
			Cmdline:       cmdline,
		})
	}

	// Keep union of top 50 by CPU% and top 50 by RSS (at most ~90 rows)
	byCPU := make([]PerfProcess, len(procs))
	copy(byCPU, procs)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPUPct != byCPU[j].CPUPct {
			return byCPU[i].CPUPct > byCPU[j].CPUPct
		}
		return byCPU[i].RSSBytes > byCPU[j].RSSBytes
	})
	byMem := make([]PerfProcess, len(procs))
	copy(byMem, procs)
	sort.Slice(byMem, func(i, j int) bool {
		return byMem[i].RSSBytes > byMem[j].RSSBytes
	})

	kept := make(map[int]bool)
	var outProcs []PerfProcess
	for i := 0; i < len(byCPU) && i < 50; i++ {
		if !kept[byCPU[i].PID] {
			kept[byCPU[i].PID] = true
			outProcs = append(outProcs, byCPU[i])
		}
	}
	for i := 0; i < len(byMem) && i < 40; i++ {
		if !kept[byMem[i].PID] {
			kept[byMem[i].PID] = true
			outProcs = append(outProcs, byMem[i])
		}
	}
	ov.Processes = outProcs

	if !useSudo && strings.TrimSpace(sshUser) != "root" {
		ov.Warnings = append(ov.Warnings, i18n.L(lang,
			"当前以非 root 且未开启 sudo 采样，部分跨用户进程的 smaps / FD / 内核栈 / perf 采样可能受限，建议开启「sudo」开关。",
			"Sampling as non-root with sudo OFF; cross-user smaps, FDs, kernel stacks, and perf profiling may be restricted. Enable 'sudo' for full visibility."))
	}
	if len(ov.OOMEvents) > 0 {
		ov.Warnings = append(ov.Warnings, i18n.L(lang,
			fmt.Sprintf("检测到内核近期触发了 %d 条 OOM Killer 记录，请切换至「内存与泄漏」模式查看案发现场。", len(ov.OOMEvents)),
			fmt.Sprintf("Detected %d recent kernel OOM Killer log entries; switch to Memory & Leak mode to inspect.", len(ov.OOMEvents))))
	}
	return ov
}

type procStatRaw struct {
	user, nice, sys, idle, iowait, irq, softirq, steal uint64
}

type procStatSnap struct {
	total        procStatRaw
	cores        map[int]procStatRaw
	ctxt         uint64
	procsRunning int
	procsBlocked int
}

func parseProcStatSnap(raw string) procStatSnap {
	s := procStatSnap{cores: make(map[int]procStatRaw)}
	for _, ln := range nonEmptyLines(raw) {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		if f[0] == "cpu" && len(f) >= 8 {
			s.total = parseCPUFields(f[1:])
		} else if strings.HasPrefix(f[0], "cpu") && len(f) >= 8 {
			if idx, err := strconv.Atoi(strings.TrimPrefix(f[0], "cpu")); err == nil {
				s.cores[idx] = parseCPUFields(f[1:])
			}
		} else if f[0] == "ctxt" {
			s.ctxt, _ = strconv.ParseUint(f[1], 10, 64)
		} else if f[0] == "procs_running" {
			s.procsRunning, _ = strconv.Atoi(f[1])
		} else if f[0] == "procs_blocked" {
			s.procsBlocked, _ = strconv.Atoi(f[1])
		}
	}
	return s
}

func parseCPUFields(f []string) procStatRaw {
	var r procStatRaw
	if len(f) > 0 {
		r.user, _ = strconv.ParseUint(f[0], 10, 64)
	}
	if len(f) > 1 {
		r.nice, _ = strconv.ParseUint(f[1], 10, 64)
	}
	if len(f) > 2 {
		r.sys, _ = strconv.ParseUint(f[2], 10, 64)
	}
	if len(f) > 3 {
		r.idle, _ = strconv.ParseUint(f[3], 10, 64)
	}
	if len(f) > 4 {
		r.iowait, _ = strconv.ParseUint(f[4], 10, 64)
	}
	if len(f) > 5 {
		r.irq, _ = strconv.ParseUint(f[5], 10, 64)
	}
	if len(f) > 6 {
		r.softirq, _ = strconv.ParseUint(f[6], 10, 64)
	}
	if len(f) > 7 {
		r.steal, _ = strconv.ParseUint(f[7], 10, 64)
	}
	return r
}

func diffCPUBreakdown(a, b procStatRaw) CPUBreakdown {
	sub := func(x, y uint64) uint64 {
		if x >= y {
			return x - y
		}
		return 0
	}
	du := sub(b.user, a.user) + sub(b.nice, a.nice)
	ds := sub(b.sys, a.sys)
	di := sub(b.idle, a.idle)
	dw := sub(b.iowait, a.iowait)
	dirq := sub(b.irq, a.irq)
	dsirq := sub(b.softirq, a.softirq)
	dst := sub(b.steal, a.steal)
	tot := du + ds + di + dw + dirq + dsirq + dst
	if tot == 0 {
		return CPUBreakdown{IdlePct: 100}
	}
	f := 100.0 / float64(tot)
	idlePct := round1(float64(di) * f)
	return CPUBreakdown{
		TotalPct:   round1(float64(tot-di) * f),
		UserPct:    round1(float64(du) * f),
		SysPct:     round1(float64(ds) * f),
		IOWaitPct:  round1(float64(dw) * f),
		IRQPct:     round1(float64(dirq) * f),
		SoftIRQPct: round1(float64(dsirq) * f),
		StealPct:   round1(float64(dst) * f),
		IdlePct:    idlePct,
	}
}

func parseDarwinPerfOverview(ov *HostPerfOverview, meta map[string]string, sec map[string]string, lang string) {
	ov.Memory.TotalBytes, _ = strconv.ParseUint(meta["MEMTOTAL"], 10, 64)
	for _, ln := range nonEmptyLines(sec["DARWIN_TOP"]) {
		if strings.HasPrefix(ln, "CPU usage:") {
			// CPU usage: 12.34% user, 5.67% sys, 81.99% idle
			for _, part := range strings.Split(strings.TrimPrefix(ln, "CPU usage:"), ",") {
				f := strings.Fields(strings.TrimSpace(part))
				if len(f) < 2 {
					continue
				}
				v, _ := strconv.ParseFloat(strings.TrimSuffix(f[0], "%"), 64)
				switch f[1] {
				case "user":
					ov.CPU.UserPct = round1(v)
				case "sys":
					ov.CPU.SysPct = round1(v)
				case "idle":
					ov.CPU.IdlePct = round1(v)
				}
			}
			ov.CPU.TotalPct = round1(100 - ov.CPU.IdlePct)
		}
	}
	for _, ln := range nonEmptyLines(sec["DARWIN_PS"]) {
		f := strings.Fields(ln)
		if len(f) < 10 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		user := f[2]
		state := f[3]
		cpuPct, _ := strconv.ParseFloat(f[4], 64)
		memPct, _ := strconv.ParseFloat(f[5], 64)
		rssKB, _ := strconv.ParseUint(f[6], 10, 64)
		vszKB, _ := strconv.ParseUint(f[7], 10, 64)
		nice, _ := strconv.Atoi(f[8])
		cmd := strings.Join(f[9:], " ")
		comm := f[9]
		if idx := strings.LastIndexByte(comm, '/'); idx >= 0 {
			comm = comm[idx+1:]
		}
		ov.Processes = append(ov.Processes, PerfProcess{
			PID:      pid,
			PPID:     ppid,
			User:     user,
			Comm:     comm,
			State:    state,
			CPUPct:   round1(cpuPct),
			MemPct:   round1(memPct),
			RSSBytes: rssKB * 1024,
			VSZBytes: vszKB * 1024,
			Nice:     nice,
			Runtime:  detectProcessRuntime(comm, cmd),
			Cmdline:  cmd,
		})
	}
	ov.Warnings = append(ov.Warnings, i18n.L(lang,
		"当前主机为 macOS：已采集 CPU/内存高占用进程快照；/proc 线程差分、smaps 泄漏解剖与 Linux perf 火焰图仅适用于 Linux 主机。",
		"Host runs macOS: top CPU/memory processes are collected natively; /proc thread diff, smaps leak anatomy, and Linux perf flame graphs require Linux."))
}

func resolveContainerFromCG(cg string, containerNames map[string]string) (string, string) {
	if cg == "" {
		return "", ""
	}
	m := cgroupContainerRe.FindStringSubmatch(cg)
	if len(m) < 2 {
		return "", ""
	}
	cid := m[1]
	shortID := cid
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	if name, ok := containerNames[cid]; ok {
		return shortID, name
	}
	if name, ok := containerNames[shortID]; ok {
		return shortID, name
	}
	return shortID, shortID
}

func detectProcessRuntime(comm, cmdline string) string {
	lc := strings.ToLower(comm + " " + cmdline)
	c := strings.ToLower(comm)
	switch {
	case c == "java" || strings.Contains(lc, "java ") || strings.Contains(lc, ".jar") || strings.Contains(lc, "catalina"):
		return "java"
	case strings.HasPrefix(c, "python") || strings.Contains(lc, "python3 ") || strings.Contains(lc, "uvicorn") || strings.Contains(lc, "gunicorn"):
		return "python"
	case c == "node" || c == "nodejs" || strings.Contains(lc, "node "):
		return "node"
	case strings.Contains(c, "mysqld") || strings.Contains(c, "mariadbd"):
		return "mysql"
	case strings.Contains(c, "redis"):
		return "redis"
	case strings.Contains(c, "postgres"):
		return "postgres"
	case strings.Contains(c, "nginx") || strings.Contains(c, "openresty"):
		return "nginx"
	case strings.Contains(lc, "go-build") || strings.Contains(c, "kube-") || strings.Contains(c, "dockerd") || strings.Contains(c, "containerd") || strings.Contains(c, "prometheus") || strings.Contains(c, "etcd") || strings.Contains(c, "webops"):
		return "go"
	default:
		return "native"
	}
}

// ---------- 2. Single Process Deep Inspection (Threads + Memory Anatomy + Cgroup + FD) ----------

func buildProcessDetailScript(pid, sampleSec int) string {
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 3 {
		sampleSec = 3
	}
	return fmt.Sprintf(`
export PATH="$PATH:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin"
PID=%d
SAMPLE_SEC=%d
OS_NAME=$(uname -s 2>/dev/null || echo Linux)
echo "===META==="
echo "OS=$OS_NAME"
if [ "$OS_NAME" != "Linux" ]; then
  ps -ww -p "$PID" -o pid=,ppid=,user=,state=,nice=,rss=,vsz=,command= 2>/dev/null || true
  exit 0
fi
if [ ! -d "/proc/$PID" ]; then
  echo "MISSING=1"
  exit 0
fi
echo "CLK=$(getconf CLK_TCK 2>/dev/null || echo 100)"
echo "EXE=$(readlink -f "/proc/$PID/exe" 2>/dev/null || true)"
echo "CWD=$(readlink -f "/proc/$PID/cwd" 2>/dev/null || true)"
echo "WCHAN=$(cat "/proc/$PID/wchan" 2>/dev/null || true)"
echo "OOM_SCORE=$(cat "/proc/$PID/oom_score" 2>/dev/null || echo 0)"
echo "USER=$(ps -o user= -p "$PID" 2>/dev/null | tr -d ' ')"
echo "CMDLINE=$(tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null | head -c 32768)"
echo "COMM=$(cat "/proc/$PID/comm" 2>/dev/null || true)"
CG=$(grep -m1 -oE '(docker-|docker/|containerd-|cri-containerd-|libpod-)[0-9a-f]{12,64}' "/proc/$PID/cgroup" 2>/dev/null | head -n1)
echo "CG_MATCH=$CG"
if [ -n "$CG" ] && command -v docker >/dev/null 2>&1; then
  echo "DOCKER_MAP=$(docker ps --no-trunc --format '{{.ID}}={{.Names}}' 2>/dev/null | tr '\n' ',' || true)"
fi

echo "===STATUS==="
grep -E '^(State|PPid|Threads|VmPeak|VmSize|VmHWM|VmRSS|RssAnon|RssFile|RssShmem|VmSwap):' "/proc/$PID/status" 2>/dev/null || true

echo "===STAT==="
cat "/proc/$PID/stat" 2>/dev/null || true

echo "===IO==="
cat "/proc/$PID/io" 2>/dev/null || true

echo "===LIMITS==="
grep -i 'max open files' "/proc/$PID/limits" 2>/dev/null || true

echo "===FD==="
if [ -r "/proc/$PID/fd" ]; then
  ls -l "/proc/$PID/fd" 2>/dev/null | awk '
    NR>1 {
      tot++
      tgt = $NF
      if ($0 ~ /\(deleted\)/) {
        del[++dc] = $(NF-1) " " $NF
      }
      if (tgt ~ /^socket:/) by["socket"]++
      else if (tgt ~ /^pipe:/) by["pipe"]++
      else if (tgt ~ /^anon_inode:/) by["anon_inode"]++
      else if (tgt ~ /^\/dev\//) by["device"]++
      else by["file"]++
    }
    END {
      print "FD_TOTAL=" tot+0
      for (k in by) print "FD_TYPE_" k "=" by[k]
      for (i=1; i<=dc && i<=25; i++) print "FD_DEL=" del[i]
    }
  '
fi

echo "===SMAPS_ROLLUP==="
if [ -r "/proc/$PID/smaps_rollup" ]; then
  cat "/proc/$PID/smaps_rollup" 2>/dev/null || true
fi

echo "===SMAPS_TOP==="
if [ -r "/proc/$PID/smaps" ]; then
  awk '
    /^[0-9a-f]+-[0-9a-f]+ / {
      name = ""
      if (NF >= 6) {
        for (i=6; i<=NF; i++) name = (i==6 ? $i : name " " $i)
      } else {
        name = "[anon]"
      }
      if (name == "") name = "[anon]"
      cnt[name]++
      cur = name
      next
    }
    /^Rss:/ { rss[cur] += $2 }
    /^Pss:/ { pss[cur] += $2 }
    /^Private_Dirty:/ { pd[cur] += $2 }
    /^Swap:/ { sw[cur] += $2 }
    END {
      for (k in cnt) {
        if (rss[k] + sw[k] > 0) {
          printf "%%d\t%%d\t%%d\t%%d\t%%d\t%%s\n", rss[k]+0, pss[k]+0, pd[k]+0, sw[k]+0, cnt[k]+0, k
        }
      }
    }
  ' "/proc/$PID/smaps" 2>/dev/null | sort -k1 -rn | head -n 25
fi

echo "===CGROUP==="
CG_REL=$(awk -F: '$1=="0" {print $3; exit}' "/proc/$PID/cgroup" 2>/dev/null)
if [ -n "$CG_REL" ] && [ -d "/sys/fs/cgroup$CG_REL" ]; then
  CG_DIR="/sys/fs/cgroup$CG_REL"
  [ -r "$CG_DIR/cpu.stat" ] && sed 's/^/CPU_/' "$CG_DIR/cpu.stat" 2>/dev/null || true
  [ -r "$CG_DIR/memory.current" ] && echo "MEM_CURRENT=$(cat "$CG_DIR/memory.current" 2>/dev/null)" || true
  [ -r "$CG_DIR/memory.max" ] && echo "MEM_MAX=$(cat "$CG_DIR/memory.max" 2>/dev/null)" || true
  [ -r "$CG_DIR/memory.events" ] && sed 's/^/MEMEV_/' "$CG_DIR/memory.events" 2>/dev/null || true
else
  CG_CPU=$(awk -F: '$2 ~ /cpu/ {print $3; exit}' "/proc/$PID/cgroup" 2>/dev/null)
  CG_MEM=$(awk -F: '$2 ~ /memory/ {print $3; exit}' "/proc/$PID/cgroup" 2>/dev/null)
  [ -n "$CG_CPU" ] && [ -r "/sys/fs/cgroup/cpu$CG_CPU/cpu.stat" ] && sed 's/^/CPU_/' "/sys/fs/cgroup/cpu$CG_CPU/cpu.stat" 2>/dev/null || true
  [ -n "$CG_MEM" ] && [ -r "/sys/fs/cgroup/memory$CG_MEM/memory.usage_in_bytes" ] && echo "MEM_CURRENT=$(cat "/sys/fs/cgroup/memory$CG_MEM/memory.usage_in_bytes" 2>/dev/null)" || true
  [ -n "$CG_MEM" ] && [ -r "/sys/fs/cgroup/memory$CG_MEM/memory.limit_in_bytes" ] && echo "MEM_MAX=$(cat "/sys/fs/cgroup/memory$CG_MEM/memory.limit_in_bytes" 2>/dev/null)" || true
fi

echo "===TSTAT1==="
awk '
  FNR==1 {
    s = $0
    p1 = index(s, "(")
    p2 = 0
    for (i = length(s); i >= 1; i--) { if (substr(s, i, 1) == ")") { p2 = i; break } }
    if (p1 > 0 && p2 > p1) {
      tid = substr(s, 1, p1 - 2)
      rest = substr(s, p2 + 2)
      n = split(rest, a, " ")
      if (n >= 15) print tid, a[12], a[13]
    }
  }
' "/proc/$PID"/task/[0-9]*/stat 2>/dev/null || true
sleep "$SAMPLE_SEC"
echo "===TSTAT2==="
awk '
  FNR==1 {
    s = $0
    p1 = index(s, "(")
    p2 = 0
    for (i = length(s); i >= 1; i--) { if (substr(s, i, 1) == ")") { p2 = i; break } }
    if (p1 > 0 && p2 > p1) {
      tid = substr(s, 1, p1 - 2)
      comm = substr(s, p1 + 1, p2 - p1 - 1)
      rest = substr(s, p2 + 2)
      n = split(rest, a, " ")
      if (n >= 15) printf "%%s\t%%s\t%%s\t%%s\t%%s\n", tid, a[1], a[12], a[13], comm
    }
  }
' "/proc/$PID"/task/[0-9]*/stat 2>/dev/null || true
echo "===TCTX==="
awk '
  /^Pid:/ { tid = $2 }
  /^voluntary_ctxt_switches:/ { vc[tid] = $2 }
  /^nonvoluntary_ctxt_switches:/ { nvc[tid] = $2 }
  END { for (t in vc) printf "%%s\t%%s\t%%s\n", t, vc[t]+0, nvc[t]+0 }
' "/proc/$PID"/task/[0-9]*/status 2>/dev/null | head -n 200 || true
`, pid, sampleSec)
}

func (p *PerfDiagnostics) InspectProcessDetail(ctx context.Context, host *model.Host, pid int, sampleSec int, lang string, useSudo bool) (*ProcessDetailResult, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %d", pid)
	}
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 3 {
		sampleSec = 3
	}
	pctx, cancel := context.WithTimeout(ctx, time.Duration(sampleSec+20)*time.Second)
	defer cancel()

	stdout, stderr, _, err := p.sshMgr.ExecOutputWithSudo(pctx, host, buildProcessDetailScript(pid, sampleSec), useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("inspect process %d failed: %v (%s)", pid, err, strings.TrimSpace(stderr))
	}
	return ParseProcessDetail(host.ID, pid, stdout, sampleSec, lang)
}

func ParseProcessDetail(hostID string, pid int, raw string, sampleSec int, lang string) (*ProcessDetailResult, error) {
	sec := splitSections(raw)
	meta := make(map[string]string)
	for _, ln := range nonEmptyLines(sec["META"]) {
		if k, v, ok := strings.Cut(ln, "="); ok {
			meta[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if meta["MISSING"] == "1" {
		return nil, fmt.Errorf("%s", i18n.L(lang, fmt.Sprintf("进程 PID %d 已退出或不存在", pid), fmt.Sprintf("Process PID %d no longer exists", pid)))
	}

	res := &ProcessDetailResult{
		HostID:       hostID,
		PID:          pid,
		User:         meta["USER"],
		Comm:         meta["COMM"],
		Exe:          meta["EXE"],
		Cwd:          meta["CWD"],
		Wchan:        meta["WCHAN"],
		Cmdline:      meta["CMDLINE"],
		FDByType:     map[string]int{},
		DeletedFiles: []string{},
		Threads:      []PerfThread{},
		Warnings:     []string{},
		CollectedAt:  time.Now().UTC(),
	}
	res.OOMScore, _ = strconv.Atoi(meta["OOM_SCORE"])
	if res.Cmdline == "" {
		res.Cmdline = res.Comm
	}
	res.Runtime = detectProcessRuntime(res.Comm, res.Cmdline)

	// Container name resolution
	containerNames := make(map[string]string)
	for _, pair := range strings.Split(meta["DOCKER_MAP"], ",") {
		if k, v, ok := strings.Cut(pair, "="); ok && k != "" && v != "" {
			containerNames[k] = v
			if len(k) >= 12 {
				containerNames[k[:12]] = v
			}
		}
	}
	res.ContainerID, res.ContainerName = resolveContainerFromCG(meta["CG_MATCH"], containerNames)

	if !strings.EqualFold(meta["OS"], "Linux") && meta["OS"] != "" {
		res.Warnings = append(res.Warnings, i18n.L(lang,
			"macOS 主机不支持 /proc 线程与 smaps 深度剖析。",
			"macOS does not expose Linux /proc threads or smaps anatomy."))
		return res, nil
	}

	// /proc/<pid>/status
	for _, ln := range nonEmptyLines(sec["STATUS"]) {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		f := strings.Fields(strings.TrimSpace(v))
		if len(f) == 0 {
			continue
		}
		switch k {
		case "State":
			res.State = f[0]
		case "PPid":
			res.PPID, _ = strconv.Atoi(f[0])
		case "Threads":
			res.ThreadCount, _ = strconv.Atoi(f[0])
		case "VmPeak":
			res.Memory.VmPeakKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "VmSize":
			res.Memory.VmSizeKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "VmHWM":
			res.Memory.VmHWMKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "VmRSS":
			res.Memory.RSSKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "RssAnon":
			res.Memory.AnonKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "RssShmem":
			res.Memory.ShmemKB, _ = strconv.ParseUint(f[0], 10, 64)
		case "VmSwap":
			res.Memory.SwapKB, _ = strconv.ParseUint(f[0], 10, 64)
		}
	}

	// Nice from /proc/<pid>/stat
	if stLine := strings.TrimSpace(sec["STAT"]); stLine != "" {
		if p2 := strings.LastIndexByte(stLine, ')'); p2 > 0 && p2+2 < len(stLine) {
			af := strings.Fields(stLine[p2+2:])
			if len(af) >= 17 {
				res.Nice, _ = strconv.Atoi(af[16])
			}
		}
	}

	// IO
	for _, ln := range nonEmptyLines(sec["IO"]) {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			switch strings.TrimSpace(k) {
			case "read_bytes":
				res.ReadBytes = n
			case "write_bytes":
				res.WriteBytes = n
			}
		}
	}

	// FD limits & summary
	if lim := strings.TrimSpace(sec["LIMITS"]); lim != "" {
		f := strings.Fields(lim)
		if len(f) >= 5 {
			res.FDLimit = f[3] + " / " + f[4]
		}
	}
	for _, ln := range nonEmptyLines(sec["FD"]) {
		switch {
		case strings.HasPrefix(ln, "FD_TOTAL="):
			res.FDCount, _ = strconv.Atoi(strings.TrimPrefix(ln, "FD_TOTAL="))
		case strings.HasPrefix(ln, "FD_TYPE_"):
			rest := strings.TrimPrefix(ln, "FD_TYPE_")
			if k, v, ok := strings.Cut(rest, "="); ok {
				n, _ := strconv.Atoi(v)
				res.FDByType[k] = n
			}
		case strings.HasPrefix(ln, "FD_DEL="):
			res.DeletedFiles = append(res.DeletedFiles, strings.TrimSpace(strings.TrimPrefix(ln, "FD_DEL=")))
		}
	}

	// smaps_rollup
	for _, ln := range nonEmptyLines(sec["SMAPS_ROLLUP"]) {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		val, _ := strconv.ParseUint(f[0], 10, 64)
		switch strings.TrimSpace(k) {
		case "Rss":
			res.Memory.RSSKB = val
		case "Pss":
			res.Memory.PSSKB = val
		case "Private_Dirty":
			res.Memory.PrivateDirtyKB = val
		case "Private_Clean":
			res.Memory.PrivateCleanKB = val
		case "Shared_Dirty":
			res.Memory.SharedDirtyKB = val
		case "Anonymous":
			res.Memory.AnonKB = val
		case "Swap":
			res.Memory.SwapKB = val
		}
	}

	// smaps Top regions
	for _, ln := range nonEmptyLines(sec["SMAPS_TOP"]) {
		parts := strings.SplitN(ln, "\t", 6)
		if len(parts) < 6 {
			continue
		}
		rss, _ := strconv.ParseUint(parts[0], 10, 64)
		pss, _ := strconv.ParseUint(parts[1], 10, 64)
		pd, _ := strconv.ParseUint(parts[2], 10, 64)
		sw, _ := strconv.ParseUint(parts[3], 10, 64)
		cnt, _ := strconv.Atoi(parts[4])
		name := strings.TrimSpace(parts[5])
		res.Memory.Regions = append(res.Memory.Regions, ProcessMemRegion{
			Name:           name,
			Kind:           classifyMemRegion(name),
			RSSKB:          rss,
			PSSKB:          pss,
			PrivateDirtyKB: pd,
			SwapKB:         sw,
			Count:          cnt,
		})
	}

	// Cgroup CPU throttling & memory limit
	for _, ln := range nonEmptyLines(sec["CGROUP"]) {
		switch {
		case strings.HasPrefix(ln, "CPU_nr_throttled "):
			res.Cgroup.CPUThrottledCount, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(ln, "CPU_nr_throttled ")), 10, 64)
		case strings.HasPrefix(ln, "CPU_throttled_usec "):
			res.Cgroup.CPUThrottledUsec, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(ln, "CPU_throttled_usec ")), 10, 64)
		case strings.HasPrefix(ln, "CPU_throttled_time "):
			ns, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(ln, "CPU_throttled_time ")), 10, 64)
			res.Cgroup.CPUThrottledUsec = ns / 1000
		case strings.HasPrefix(ln, "MEM_CURRENT="):
			res.Cgroup.MemCurrentBytes, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(ln, "MEM_CURRENT=")), 10, 64)
		case strings.HasPrefix(ln, "MEM_MAX="):
			rawMax := strings.TrimSpace(strings.TrimPrefix(ln, "MEM_MAX="))
			if rawMax != "" && rawMax != "max" {
				v, _ := strconv.ParseUint(rawMax, 10, 64)
				// Ignore cgroup v1 unlimited sentinel (>= 1<<60)
				if v < (1 << 60) {
					res.Cgroup.MemMaxBytes = v
				}
			}
		case strings.HasPrefix(ln, "MEMEV_oom_kill "):
			res.Cgroup.MemOOMKills, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(ln, "MEMEV_oom_kill ")), 10, 64)
		}
	}

	// Differential threads
	clk, _ := strconv.ParseFloat(meta["CLK"], 64)
	if clk <= 0 {
		clk = 100
	}
	denom := clk * float64(sampleSec)
	if denom <= 0 {
		denom = 100
	}
	tPrev := make(map[int][2]uint64)
	for _, ln := range nonEmptyLines(sec["TSTAT1"]) {
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		tid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		u, _ := strconv.ParseUint(f[1], 10, 64)
		s, _ := strconv.ParseUint(f[2], 10, 64)
		tPrev[tid] = [2]uint64{u, s}
	}
	tCtx := make(map[int][2]uint64)
	for _, ln := range nonEmptyLines(sec["TCTX"]) {
		parts := strings.Split(ln, "\t")
		if len(parts) < 3 {
			continue
		}
		tid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		vc, _ := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
		nvc, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		tCtx[tid] = [2]uint64{vc, nvc}
	}
	for _, ln := range nonEmptyLines(sec["TSTAT2"]) {
		parts := strings.Split(ln, "\t")
		if len(parts) < 5 {
			continue
		}
		tid, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		st := strings.TrimSpace(parts[1])
		u2, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		s2, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
		name := strings.TrimSpace(parts[4])
		var du, ds uint64
		if pr, ok := tPrev[tid]; ok {
			if u2 >= pr[0] {
				du = u2 - pr[0]
			}
			if s2 >= pr[1] {
				ds = s2 - pr[1]
			}
		}
		up := round1(float64(du) * 100.0 / denom)
		sp := round1(float64(ds) * 100.0 / denom)
		ctxPair := tCtx[tid]
		res.Threads = append(res.Threads, PerfThread{
			TID:        tid,
			HexTID:     fmt.Sprintf("0x%x", tid),
			Name:       name,
			State:      st,
			CPUPct:     round1(up + sp),
			UserCPUPct: up,
			SysCPUPct:  sp,
			VolCtx:     ctxPair[0],
			NonVolCtx:  ctxPair[1],
		})
	}
	sort.Slice(res.Threads, func(i, j int) bool {
		if res.Threads[i].CPUPct != res.Threads[j].CPUPct {
			return res.Threads[i].CPUPct > res.Threads[j].CPUPct
		}
		return res.Threads[i].NonVolCtx > res.Threads[j].NonVolCtx
	})
	if len(res.Threads) > 60 {
		res.Threads = res.Threads[:60]
	}

	if res.Cgroup.CPUThrottledCount > 0 {
		res.Warnings = append(res.Warnings, i18n.L(lang,
			fmt.Sprintf("容器/cgroup 检测到 CPU CFS 限流（累计限流 %d 次，耗时 %.1f 秒），即使宿主机 CPU 有余量也会引起卡顿。", res.Cgroup.CPUThrottledCount, float64(res.Cgroup.CPUThrottledUsec)/1e6),
			fmt.Sprintf("Cgroup CPU throttling detected (%d periods, %.1fs throttled); container latency may spike even when host CPU is idle.", res.Cgroup.CPUThrottledCount, float64(res.Cgroup.CPUThrottledUsec)/1e6)))
	}
	if len(res.DeletedFiles) > 0 {
		res.Warnings = append(res.Warnings, i18n.L(lang,
			fmt.Sprintf("发现 %d 个已删除但仍被该进程占用的 (deleted) 文件句柄，可能导致磁盘/内存持续不释放。", len(res.DeletedFiles)),
			fmt.Sprintf("Found %d open (deleted) file descriptors held by this process.", len(res.DeletedFiles))))
	}
	return res, nil
}

func classifyMemRegion(name string) string {
	switch {
	case strings.Contains(name, "(deleted)"):
		return "deleted"
	case name == "[heap]":
		return "heap"
	case name == "[anon]" || strings.HasPrefix(name, "[anon:"):
		return "anon"
	case strings.HasPrefix(name, "[stack"):
		return "stack"
	case strings.Contains(name, ".so"):
		return "lib"
	default:
		return "file"
	}
}

// ---------- 3. On-Demand Deep Profiling & Flame Graph Sampling ----------

// BuildProcessProfileScript validates the request and builds a safe, timeout-bounded remote script.
func BuildProcessProfileScript(pid int, req ProcessProfileRequest) (script string, engine string, err error) {
	if pid <= 0 {
		return "", "", fmt.Errorf("invalid pid: %d", pid)
	}
	dur := req.DurationSec
	if dur <= 0 {
		dur = 5
	}
	if dur > 15 {
		dur = 15
	}
	if req.TID < 0 {
		return "", "", fmt.Errorf("invalid tid: %d", req.TID)
	}
	cname := strings.TrimSpace(req.ContainerName)
	if cname != "" && !safeContainerNameRe.MatchString(cname) {
		return "", "", fmt.Errorf("invalid container name: %s", cname)
	}

	header := `export PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/usr/lib/jvm/default-java/bin"
run_t() {
  local sec="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$sec" "$@"
  else
    "$@"
  fi
}
`
	// Helper to run JDK tools (jstack/jstat/jcmd/jmap) either on host or inside container if containerName is provided
	jdkHelper := func(tool, extraArgs string) string {
		if cname != "" {
			return fmt.Sprintf(`
if command -v %s >/dev/null 2>&1; then
  run_t %d %s %s %d
elif command -v docker >/dev/null 2>&1; then
  NS_PID=$(awk '/^NSpid:/ {print $NF; exit}' /proc/%d/status 2>/dev/null)
  [ -n "$NS_PID" ] || NS_PID=1
  run_t %d docker exec %s %s %s "$NS_PID"
else
  echo "WEBOPS_MISSING_TOOL:%s"
  exit 127
fi
`, tool, dur+5, tool, extraArgs, pid, pid, dur+5, shellQuoteDiag(cname), tool, extraArgs, tool)
		}
		return fmt.Sprintf(`
if command -v %s >/dev/null 2>&1; then
  run_t %d %s %s %d
else
  echo "WEBOPS_MISSING_TOOL:%s"
  exit 127
fi
`, tool, dur+5, tool, extraArgs, pid, tool)
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "flame_perf":
		s := header + fmt.Sprintf(`
if ! command -v perf >/dev/null 2>&1; then
  echo "WEBOPS_MISSING_TOOL:perf"
  exit 127
fi
TMPD=$(mktemp -d 2>/dev/null || echo "/tmp/.wops_perf_$$")
trap 'rm -rf "$TMPD"' EXIT INT TERM
run_t %d perf record -F 99 -g -p %d -o "$TMPD/perf.data" -- sleep %d >/dev/null 2>"$TMPD/rec.err" || true
if [ ! -s "$TMPD/perf.data" ]; then
  cat "$TMPD/rec.err" >&2
  exit 1
fi
run_t 10 perf script -i "$TMPD/perf.data" 2>/dev/null | head -n 40000
`, dur+6, pid, dur)
		return s, "perf", nil

	case "flame_jstack":
		// Sample jstack 8-12 times across dur seconds and fold RUNNABLE threads into a Flame Graph
		frames := dur * 2
		if frames < 4 {
			frames = 4
		}
		if frames > 16 {
			frames = 16
		}
		if cname != "" {
			s := header + fmt.Sprintf(`
USE_DOCKER=0
if ! command -v jstack >/dev/null 2>&1; then
  if command -v docker >/dev/null 2>&1; then
    USE_DOCKER=1
    NS_PID=$(awk '/^NSpid:/ {print $NF; exit}' /proc/%d/status 2>/dev/null)
    [ -n "$NS_PID" ] || NS_PID=1
  else
    echo "WEBOPS_MISSING_TOOL:jstack"
    exit 127
  fi
fi
i=0
while [ "$i" -lt %d ]; do
  echo "===JSTACK_FRAME==="
  if [ "$USE_DOCKER" = "1" ]; then
    run_t 4 docker exec %s jstack "$NS_PID" 2>/dev/null || true
  else
    run_t 4 jstack %d 2>/dev/null || true
  fi
  i=$((i+1))
  [ "$i" -lt %d ] && sleep 0.4
done
`, pid, frames, shellQuoteDiag(cname), pid, frames)
			return s, "jstack-sampler", nil
		}
		s := header + fmt.Sprintf(`
if ! command -v jstack >/dev/null 2>&1; then
  echo "WEBOPS_MISSING_TOOL:jstack"
  exit 127
fi
i=0
while [ "$i" -lt %d ]; do
  echo "===JSTACK_FRAME==="
  run_t 4 jstack %d 2>/dev/null || true
  i=$((i+1))
  [ "$i" -lt %d ] && sleep 0.4
done
`, frames, pid, frames)
		return s, "jstack-sampler", nil

	case "flame_asprof":
		s := header + fmt.Sprintf(`
ASPROF=""
if command -v asprof >/dev/null 2>&1; then ASPROF="asprof"
elif command -v profiler.sh >/dev/null 2>&1; then ASPROF="profiler.sh"
fi
if [ -z "$ASPROF" ]; then
  echo "WEBOPS_MISSING_TOOL:asprof"
  exit 127
fi
run_t %d "$ASPROF" -d %d -o collapsed %d
`, dur+6, dur, pid)
		return s, "async-profiler", nil

	case "flame_pyspy":
		s := header + fmt.Sprintf(`
if ! command -v py-spy >/dev/null 2>&1; then
  echo "WEBOPS_MISSING_TOOL:py-spy"
  exit 127
fi
TMPD=$(mktemp -d 2>/dev/null || echo "/tmp/.wops_pyspy_$$")
trap 'rm -rf "$TMPD"' EXIT INT TERM
run_t %d py-spy record --format raw --duration %d --pid %d -o "$TMPD/out.folded" >/dev/null
cat "$TMPD/out.folded"
`, dur+6, dur, pid)
		return s, "py-spy", nil

	case "jstack":
		return header + jdkHelper("jstack", ""), "jstack", nil

	case "jstat":
		return header + jdkHelper("jstat", "-gcutil") + "", "jstat", nil

	case "jmap_histo":
		// Prefer jcmd GC.class_histogram (non-live by default, minimal STW), fallback to jmap -histo
		if cname != "" {
			s := header + fmt.Sprintf(`
if command -v jcmd >/dev/null 2>&1; then
  run_t 10 jcmd %d GC.class_histogram | head -n 70
elif command -v jmap >/dev/null 2>&1; then
  run_t 10 jmap -histo %d | head -n 70
elif command -v docker >/dev/null 2>&1; then
  NS_PID=$(awk '/^NSpid:/ {print $NF; exit}' /proc/%d/status 2>/dev/null)
  [ -n "$NS_PID" ] || NS_PID=1
  run_t 10 docker exec %s jcmd "$NS_PID" GC.class_histogram 2>/dev/null | head -n 70 || run_t 10 docker exec %s jmap -histo "$NS_PID" | head -n 70
else
  echo "WEBOPS_MISSING_TOOL:jcmd/jmap"
  exit 127
fi
`, pid, pid, pid, shellQuoteDiag(cname), shellQuoteDiag(cname))
			return s, "jcmd/jmap", nil
		}
		s := header + fmt.Sprintf(`
if command -v jcmd >/dev/null 2>&1; then
  run_t 10 jcmd %d GC.class_histogram | head -n 70
elif command -v jmap >/dev/null 2>&1; then
  run_t 10 jmap -histo %d | head -n 70
else
  echo "WEBOPS_MISSING_TOOL:jcmd/jmap"
  exit 127
fi
`, pid, pid)
		return s, "jcmd/jmap", nil

	case "jcmd_nmt":
		return header + jdkHelper("jcmd", "VM.native_memory summary"), "jcmd-nmt", nil

	case "kernel_stack":
		if req.TID > 0 {
			s := fmt.Sprintf(`
if [ ! -r /proc/%d/task/%d/stack ]; then
  echo "Cannot read /proc/%d/task/%d/stack (requires root/sudo)" >&2
  exit 1
fi
echo "=== TID %d ($(cat /proc/%d/task/%d/comm 2>/dev/null)) ==="
cat /proc/%d/task/%d/stack
`, pid, req.TID, pid, req.TID, req.TID, pid, req.TID, pid, req.TID)
			return s, "proc-kernel-stack", nil
		}
		s := fmt.Sprintf(`
if [ ! -d /proc/%d/task ]; then
  echo "Process %d not found" >&2
  exit 1
fi
cnt=0
for td in /proc/%d/task/*; do
  [ -r "$td/stack" ] || continue
  tid=$(basename "$td")
  comm=$(cat "$td/comm" 2>/dev/null)
  st=$(awk '/^State:/ {print $2; exit}' "$td/status" 2>/dev/null)
  echo "=== TID $tid ($comm) [$st] ==="
  cat "$td/stack" 2>/dev/null || true
  cnt=$((cnt+1))
  [ "$cnt" -ge 15 ] && break
done
`, pid, pid, pid)
		return s, "proc-kernel-stack", nil

	case "strace":
		targetFlag := fmt.Sprintf("-f -p %d", pid)
		if req.TID > 0 {
			targetFlag = fmt.Sprintf("-p %d", req.TID)
		}
		s := header + fmt.Sprintf(`
if ! command -v strace >/dev/null 2>&1; then
  echo "WEBOPS_MISSING_TOOL:strace"
  exit 127
fi
run_t %d strace -c %s 2>&1 || true
`, dur, targetFlag)
		return s, "strace", nil

	case "go_pprof_heap", "go_pprof_goroutine":
		port := req.PprofPort
		if port < 1 || port > 65535 {
			return "", "", fmt.Errorf("invalid localhost pprof port (1-65535): %d", port)
		}
		endpoint := "heap?debug=1"
		if kind == "go_pprof_goroutine" {
			endpoint = "goroutine?debug=1"
		}
		// Strictly localhost 127.0.0.1 only — zero SSRF risk
		s := header + fmt.Sprintf(`
if ! command -v curl >/dev/null 2>&1; then
  echo "WEBOPS_MISSING_TOOL:curl"
  exit 127
fi
run_t 8 curl -fsS "http://127.0.0.1:%d/debug/pprof/%s" | head -n 300
`, port, endpoint)
		return s, "go-pprof", nil

	default:
		return "", "", fmt.Errorf("unsupported profile kind: %s", req.Kind)
	}
}

func (p *PerfDiagnostics) SampleProcessProfile(ctx context.Context, host *model.Host, pid int, req ProcessProfileRequest, lang string, useSudo bool) (*ProcessProfileResult, error) {
	// For jstat, sample 3 intervals of 1s
	if strings.EqualFold(req.Kind, "jstat") {
		req.DurationSec = 4
	}
	script, engine, err := BuildProcessProfileScript(pid, req)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(req.Kind, "jstat") {
		// Append "1000 3" after PID in jstat invocation cleanly
		script = strings.ReplaceAll(script, fmt.Sprintf("jstat -gcutil %d", pid), fmt.Sprintf("jstat -gcutil %d 1000 3", pid))
		script = strings.ReplaceAll(script, `jstat -gcutil "$NS_PID"`, `jstat -gcutil "$NS_PID" 1000 3`)
	}
	if strings.EqualFold(req.Kind, "jcmd_nmt") {
		// jcmd syntax is `jcmd <pid> VM.native_memory summary`
		script = strings.ReplaceAll(script, fmt.Sprintf("jcmd VM.native_memory summary %d", pid), fmt.Sprintf("jcmd %d VM.native_memory summary", pid))
		script = strings.ReplaceAll(script, `jcmd VM.native_memory summary "$NS_PID"`, `jcmd "$NS_PID" VM.native_memory summary`)
	}

	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	start := time.Now()
	stdout, stderr, code, runErr := p.sshMgr.ExecOutputWithSudo(pctx, host, script, useSudo)
	durMs := time.Since(start).Milliseconds()

	if strings.Contains(stdout, "WEBOPS_MISSING_TOOL:") {
		missing := strings.TrimSpace(strings.SplitN(stdout, "WEBOPS_MISSING_TOOL:", 2)[1])
		missing = strings.SplitN(missing, "\n", 2)[0]
		return nil, fmt.Errorf("%s", i18n.L(lang,
			fmt.Sprintf("宿主机未安装 %s 工具，请先安装对应诊断工具后重试。", missing),
			fmt.Sprintf("Tool %q is not installed on the target host.", missing)))
	}
	if runErr != nil && strings.TrimSpace(stdout) == "" {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, fmt.Errorf("profile %s failed (exit %d): %s", req.Kind, code, msg)
	}

	res := &ProcessProfileResult{
		Kind:        strings.ToLower(strings.TrimSpace(req.Kind)),
		PID:         pid,
		Engine:      engine,
		DurationMs:  durMs,
		CollectedAt: time.Now().UTC(),
	}

	switch res.Kind {
	case "flame_perf":
		stacks, total := FoldPerfScript(stdout)
		res.Stacks = stacks
		res.TotalSamples = total
		res.Hotspots = ComputeFlameHotspots(stacks, 15)
		res.Output = formatHotspotsSummary(res.Hotspots, total)
		if total == 0 {
			res.Warnings = append(res.Warnings, i18n.L(lang,
				"采样周期内未采集到有效调用栈（可能进程当时空闲，或内核 perf_event_paranoid 限制需要 sudo）。",
				"No stack samples collected during window (process may be idle or kernel perf_event_paranoid requires sudo)."))
		}

	case "flame_jstack":
		stacks, total := FoldJStackSamples(stdout)
		res.Stacks = stacks
		res.TotalSamples = total
		res.Hotspots = ComputeFlameHotspots(stacks, 15)
		res.Output = ExtractHotJStackBlocks(stdout, req.HotHexTIDs)
		if len(res.Output) > 36000 {
			res.Output = res.Output[:36000] + "\n...(truncated)"
			res.Truncated = true
		}

	case "flame_asprof", "flame_pyspy":
		stacks, total := ParseFoldedStacksText(stdout)
		res.Stacks = stacks
		res.TotalSamples = total
		res.Hotspots = ComputeFlameHotspots(stacks, 15)
		res.Output = formatHotspotsSummary(res.Hotspots, total)

	case "jstack":
		res.Output = ExtractHotJStackBlocks(stdout, req.HotHexTIDs)
		if len(res.Output) > 48000 {
			res.Output = res.Output[:48000] + "\n...(truncated)"
			res.Truncated = true
		}

	default:
		out := strings.TrimSpace(stdout)
		if out == "" {
			out = strings.TrimSpace(stderr)
		}
		if len(out) > 48000 {
			out = out[:48000] + "\n...(truncated)"
			res.Truncated = true
		}
		res.Output = out
	}

	return res, nil
}

func formatHotspotsSummary(hotspots []FlameHotspot, total int) string {
	if len(hotspots) == 0 {
		return fmt.Sprintf("Total samples: %d (no hotspots)", total)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Total samples: %d\n\n%-8s %-8s %-8s %s\n", total, "SELF%", "TOTAL%", "SAMPLES", "FRAME"))
	for _, h := range hotspots {
		sb.WriteString(fmt.Sprintf("%-8.1f %-8.1f %-8d %s\n", h.SelfPct, h.TotalPct, h.SelfSamples, h.Frame))
	}
	return sb.String()
}

// ---------- 4. Safe Remediation Actions (renice / signal) ----------

// BuildProcessActionCommand validates parameters and builds a safe command with critical-process protection.
func BuildProcessActionCommand(pid int, req ProcessActionRequest) (string, string, error) {
	if pid <= 1 {
		return "", "", fmt.Errorf("refusing to modify critical PID %d", pid)
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "renice":
		if req.Nice == nil || *req.Nice < -20 || *req.Nice > 19 {
			return "", "", fmt.Errorf("nice value must be between -20 and 19")
		}
		cmd := fmt.Sprintf("renice -n %d -p %d", *req.Nice, pid)
		return cmd, "renice", nil
	case "signal":
		sig, ok := validSignals[strings.ToUpper(strings.TrimSpace(req.Signal))]
		if !ok {
			return "", "", fmt.Errorf("unsupported signal: %s (allowed: TERM, HUP, USR1, USR2, KILL)", req.Signal)
		}
		// Guard against terminating critical infrastructure processes on the target host
		guard := fmt.Sprintf(`
COMM=$(cat /proc/%d/comm 2>/dev/null || ps -o comm= -p %d 2>/dev/null | tr -d ' ')
case "$COMM" in
  systemd|init|sshd|dockerd|containerd|webops|launchd)
    echo "WEBOPS_PROTECTED_PROC:$COMM"
    exit 1
    ;;
esac
kill -s %s %d
`, pid, pid, sig, pid)
		return guard, "signal:" + sig, nil
	default:
		return "", "", fmt.Errorf("unsupported process action: %s", req.Action)
	}
}

func (p *PerfDiagnostics) ControlProcess(ctx context.Context, host *model.Host, pid int, req ProcessActionRequest, lang string, useSudo bool) (*ProcessActionResult, error) {
	cmd, actionTag, err := BuildProcessActionCommand(pid, req)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	stdout, stderr, code, runErr := p.sshMgr.ExecOutputWithSudo(pctx, host, cmd, useSudo)
	if strings.Contains(stdout, "WEBOPS_PROTECTED_PROC:") {
		proc := strings.TrimSpace(strings.SplitN(stdout, "WEBOPS_PROTECTED_PROC:", 2)[1])
		return nil, fmt.Errorf("%s", i18n.L(lang,
			fmt.Sprintf("出于安全保护，禁止向关键系统进程 %s (PID %d) 发送信号", proc, pid),
			fmt.Sprintf("Refused to signal protected system process %s (PID %d)", proc, pid)))
	}
	combined := strings.TrimSpace(strings.TrimSpace(stdout) + "\n" + strings.TrimSpace(stderr))
	if runErr != nil || code != 0 {
		return nil, fmt.Errorf("%s", combined)
	}
	return &ProcessActionResult{
		OK:      true,
		Action:  actionTag,
		PID:     pid,
		Command: actionTag,
		Output:  combined,
	}, nil
}
