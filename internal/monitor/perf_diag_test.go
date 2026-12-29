package monitor

import (
	"strings"
	"testing"
)

func TestParseHostPerfOverviewLinuxDifferentialAndOOM(t *testing.T) {
	raw := strings.Join([]string{
		"===META===",
		"OS=Linux",
		"CORES=4",
		"CLK=100",
		"PAGESZ=4096",
		"TOOL_perf=1",
		"TOOL_jstack=1",
		"TOOL_docker=1",
		"===LOAD===",
		"4.25 3.10 2.05 3/412 9912",
		"===MEMINFO===",
		"MemTotal:        8388608 kB",
		"MemFree:          524288 kB",
		"MemAvailable:    1048576 kB",
		"Buffers:          131072 kB",
		"Cached:          1048576 kB",
		"AnonPages:       5242880 kB",
		"Slab:             524288 kB",
		"SReclaimable:     262144 kB",
		"SUnreclaim:       262144 kB",
		"Shmem:            131072 kB",
		"SwapTotal:       2097152 kB",
		"SwapFree:        1048576 kB",
		"===DOCKER_MAP===",
		"aabbccddeeff001122334455\torder-api",
		"===OOM===",
		"[Mon Dec 28 16:00:01 2026] Out of memory: Killed process 8812 (java) total-vm:4123456kB, anon-rss:2048000kB",
		"===STAT1===",
		"cpu  1000 0 200 1000 100 0 50 0 0 0",
		"cpu0 500 0 100 500 50 0 25 0 0 0",
		"cpu1 500 0 100 500 50 0 25 0 0 0",
		"ctxt 10000",
		"procs_running 2",
		"procs_blocked 0",
		"===PSTAT1===",
		"2001 500 50",
		"2002 100 20",
		"===STAT2===",
		"cpu  1150 0 240 1000 110 0 50 0 0 0",
		"cpu0 600 0 100 500 50 0 25 0 0 0",
		"cpu1 550 0 140 500 60 0 25 0 0 0",
		"ctxt 25000",
		"procs_running 5",
		"procs_blocked 1",
		"===PSTAT2===",
		"2001\tR\t1\t620\t70\t0\t64\t4294967296\t524288\tjava",
		"2002\tS\t1\t105\t25\t0\t4\t104857600\t10240\tpython3",
		"===PEXTRA===",
		"2001\tapp\t65536\t820\tdocker-aabbccddeeff001122334455\tjava -Xmx2g -jar /app/order-api.jar",
		"2002\troot\t0\t120\t\tpython3 worker.py",
	}, "\n")

	ov := ParseHostPerfOverview("h1", "prod-01", raw, 1, "en", true, "root")
	if ov.CPUCores != 4 || !ov.Tools.Perf || !ov.Tools.JStack {
		t.Fatalf("unexpected meta/tools: cores=%d tools=%+v", ov.CPUCores, ov.Tools)
	}
	if ov.CPU.TotalPct != 100 || ov.CPU.UserPct != 75 || ov.CPU.SysPct != 20 || ov.CPU.IOWaitPct != 5 {
		t.Fatalf("unexpected CPU breakdown: %+v", ov.CPU)
	}
	if len(ov.PerCore) != 2 || ov.ContextSwSec != 15000 || ov.ProcsRunning != 5 || ov.ProcsBlocked != 1 {
		t.Fatalf("unexpected per-core/scheduler metrics: perCore=%d ctxt=%d run=%d blk=%d", len(ov.PerCore), ov.ContextSwSec, ov.ProcsRunning, ov.ProcsBlocked)
	}
	if len(ov.OOMEvents) != 1 || ov.OOMEvents[0].PID != 8812 || ov.OOMEvents[0].Process != "java" {
		t.Fatalf("unexpected OOM events: %+v", ov.OOMEvents)
	}
	if len(ov.Processes) != 2 {
		t.Fatalf("expected 2 processes, got %d", len(ov.Processes))
	}
	p0 := ov.Processes[0]
	if p0.PID != 2001 || p0.CPUPct != 140 || p0.UserCPUPct != 120 || p0.SysCPUPct != 20 {
		t.Fatalf("unexpected differential CPU on PID 2001: %+v", p0)
	}
	if p0.Runtime != "java" || p0.ContainerName != "order-api" || p0.OOMScore != 820 || p0.SwapBytes != 65536*1024 {
		t.Fatalf("unexpected process enrichment on PID 2001: %+v", p0)
	}
}

func TestParseProcessDetailThreadsSmapsCgroupAndDeletedFDs(t *testing.T) {
	raw := strings.Join([]string{
		"===META===",
		"OS=Linux",
		"CLK=100",
		"EXE=/usr/bin/java",
		"CWD=/app",
		"WCHAN=futex_wait_queue",
		"OOM_SCORE=750",
		"USER=app",
		"COMM=java",
		"CMDLINE=java -jar app.jar",
		"CG_MATCH=docker-112233445566",
		"DOCKER_MAP=112233445566=billing-svc,",
		"===STATUS===",
		"State:	R (running)",
		"PPid:	1",
		"Threads:	32",
		"VmPeak:	4096000 kB",
		"VmRSS:	2048000 kB",
		"VmSwap:	10240 kB",
		"===STAT===",
		"2001 (java) R 1 1 1 0 -1 4194304 0 0 0 0 100 20 0 0 20 5 32 0 0 0 0",
		"===IO===",
		"read_bytes: 1048576",
		"write_bytes: 2097152",
		"===LIMITS===",
		"Max open files            65535                65535                files",
		"===FD===",
		"FD_TOTAL=128",
		"FD_TYPE_socket=80",
		"FD_TYPE_file=48",
		"FD_DEL=/var/log/app.log (deleted)",
		"===SMAPS_ROLLUP===",
		"Rss:             2048000 kB",
		"Pss:             2010000 kB",
		"Private_Dirty:   1980000 kB",
		"Anonymous:       1950000 kB",
		"Swap:              10240 kB",
		"===SMAPS_TOP===",
		"1500000\t1500000\t1500000\t0\t18\t[anon]",
		"400000\t400000\t400000\t0\t1\t[heap]",
		"===CGROUP===",
		"CPU_nr_throttled 42",
		"CPU_throttled_usec 3500000",
		"MEM_CURRENT=2147483648",
		"MEM_MAX=4294967296",
		"MEMEV_oom_kill 1",
		"===TSTAT1===",
		"2010 100 10",
		"2011 50 5",
		"===TSTAT2===",
		"2010\tR\t195\t15\thttp-nio-exec-1",
		"2011\tS\t52\t5\tGC Thread#0",
		"===TCTX===",
		"2010\t500\t1200",
		"2011\t100\t50",
	}, "\n")

	det, err := ParseProcessDetail("h1", 2001, raw, 1, "en")
	if err != nil {
		t.Fatalf("ParseProcessDetail failed: %v", err)
	}
	if det.ContainerName != "billing-svc" || det.Nice != 5 || det.FDCount != 128 || len(det.DeletedFiles) != 1 {
		t.Fatalf("unexpected process detail metadata: %+v", det)
	}
	if det.Memory.PrivateDirtyKB != 1980000 || len(det.Memory.Regions) != 2 || det.Memory.Regions[0].Kind != "anon" {
		t.Fatalf("unexpected memory anatomy: %+v", det.Memory)
	}
	if det.Cgroup.CPUThrottledCount != 42 || det.Cgroup.MemOOMKills != 1 {
		t.Fatalf("unexpected cgroup stats: %+v", det.Cgroup)
	}
	if len(det.Threads) != 2 || det.Threads[0].TID != 2010 || det.Threads[0].HexTID != "0x7da" || det.Threads[0].CPUPct != 100 {
		t.Fatalf("unexpected hot thread ranking: %+v", det.Threads)
	}
}

func TestFlameGraphFoldingAndHotJStackExtract(t *testing.T) {
	perfRaw := `
app 2001 12345.001:   100000 cycles:
	ffffffff81001234 do_syscall_64+0x12 ([kernel.kallsyms])
	00007f0000001111 hot_loop+0x8 (/usr/bin/app)
	00007f0000001000 main+0x4 (/usr/bin/app)

app 2001 12345.002:   100000 cycles:
	00007f0000001111 hot_loop+0x10 (/usr/bin/app)
	00007f0000001000 main+0x4 (/usr/bin/app)
`
	stacks, total := FoldPerfScript(perfRaw)
	if total != 2 || len(stacks) != 2 {
		t.Fatalf("expected 2 perf samples across 2 stacks, got total=%d stacks=%+v", total, stacks)
	}
	foundKernel := false
	for _, s := range stacks {
		if strings.Contains(s.Stack, "app;main;hot_loop;do_syscall_64_[k]") {
			foundKernel = true
		}
	}
	if !foundKernel {
		t.Fatalf("expected reversed stack with _[k] suffix, got %+v", stacks)
	}
	hotspots := ComputeFlameHotspots(stacks, 5)
	if len(hotspots) == 0 || hotspots[0].SelfSamples != 1 {
		t.Fatalf("unexpected hotspots: %+v", hotspots)
	}

	jstackRaw := `===JSTACK_FRAME===
"http-nio-8080-exec-12" #42 daemon prio=5 os_prio=0 tid=0x01 nid=0x7da runnable
   java.lang.Thread.State: RUNNABLE
	at com.demo.OrderService.regexLoop(OrderService.java:88)
	at com.demo.OrderController.handle(OrderController.java:41)

"idle-epoll" #12 daemon prio=5 tid=0x02 nid=0x7db runnable
   java.lang.Thread.State: RUNNABLE
	at sun.nio.ch.EPollArrayWrapper.epollWait(Native Method)
`
	jstacks, jtot := FoldJStackSamples(jstackRaw)
	if jtot != 1 || len(jstacks) != 1 || !strings.Contains(jstacks[0].Stack, "http-nio-8080-exec-*;com.demo.OrderController.handle;com.demo.OrderService.regexLoop") {
		t.Fatalf("unexpected jstack folded result (idle epoll should be filtered): total=%d stacks=%+v", jtot, jstacks)
	}

	highlighted := ExtractHotJStackBlocks(jstackRaw, []string{"0x7da"})
	if !strings.Contains(highlighted, "HOT THREAD STACKS MATCHED (1)") || !strings.Contains(highlighted, "OrderService.regexLoop") {
		t.Fatalf("expected hot thread block pinned at top, got:\n%s", highlighted)
	}
}

func TestProfileAndActionSecurityValidation(t *testing.T) {
	// Reject bad container name (injection attempt)
	if _, _, err := BuildProcessProfileScript(1234, ProcessProfileRequest{
		Kind:          "jstack",
		ContainerName: "app; rm -rf /",
	}); err == nil {
		t.Fatalf("expected error on malicious containerName")
	}
	// Reject invalid pprof port
	if _, _, err := BuildProcessProfileScript(1234, ProcessProfileRequest{
		Kind:      "go_pprof_heap",
		PprofPort: 70000,
	}); err == nil {
		t.Fatalf("expected error on out-of-range pprofPort")
	}
	// Valid Go pprof script must strictly bind to 127.0.0.1
	sc, _, err := BuildProcessProfileScript(1234, ProcessProfileRequest{
		Kind:      "go_pprof_goroutine",
		PprofPort: 6060,
	})
	if err != nil || !strings.Contains(sc, "http://127.0.0.1:6060/debug/pprof/goroutine?debug=1") {
		t.Fatalf("unexpected go pprof script: err=%v sc=%s", err, sc)
	}

	// Refuse PID <= 1
	n := 10
	if _, _, err := BuildProcessActionCommand(1, ProcessActionRequest{Action: "renice", Nice: &n}); err == nil {
		t.Fatalf("expected error refusing PID 1")
	}
	// Refuse invalid signal
	if _, _, err := BuildProcessActionCommand(2001, ProcessActionRequest{Action: "signal", Signal: "KILL;id"}); err == nil {
		t.Fatalf("expected error on malicious signal")
	}
	// Valid signal must include protected process guard
	cmd, tag, err := BuildProcessActionCommand(2001, ProcessActionRequest{Action: "signal", Signal: "TERM"})
	if err != nil || tag != "signal:TERM" || !strings.Contains(cmd, "WEBOPS_PROTECTED_PROC") {
		t.Fatalf("unexpected signal command: err=%v tag=%s cmd=%s", err, tag, cmd)
	}
}
