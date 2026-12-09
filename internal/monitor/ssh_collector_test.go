package monitor

import (
	"testing"
	"time"
)

func TestParseLinuxProbeOutputWithGPU(t *testing.T) {
	raw := `===SYS===
Linux 6.8.0-45-generic
Ubuntu 24.04.1 LTS
AMD EPYC 9654 96-Core Processor
64
===STAT===
cpu  1000 20 500 8000 100 0 10 0 0 0
===LOAD===
1.25 0.90 0.75 2/412 19283
===UPTIME===
86405.32 102931.11
===MEM===
MemTotal:       131072000 kB
MemFree:        10000000 kB
MemAvailable:   65536000 kB
SwapTotal:       8388608 kB
SwapFree:        8000000 kB
===NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000    1000    0    0    0     0          0         0  1000000    1000    0    0    0     0       0          0
  eth0: 50000000  50000    0    0    0     0          0         0  25000000   25000    0    0    0     0       0          0
===DISK===
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/nvme0n1p1   100000000  40000000  60000000      40% /
tmpfs             16000000         0  16000000       0% /run
===PROC===
  PID USER     %CPU %MEM COMMAND
 1234 root     45.2 12.1 python3
  567 root      2.1  0.4 sshd
===GPU===
0, NVIDIA H100 80GB HBM3, 82, 61440, 81920, 68, 520.5, 700.0
1, NVIDIA H100 80GB HBM3, 79, 60000, 81920, 65, 510.2, 700.0
`
	ts := time.Now().UTC()
	snap := ParseLinuxProbeOutput(raw, ts)

	if snap.SysInfo.OSInfo != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("unexpected OSInfo: %q", snap.SysInfo.OSInfo)
	}
	if snap.SysInfo.CPUCores != 64 {
		t.Fatalf("expected 64 cores, got %d", snap.SysInfo.CPUCores)
	}
	if snap.Load1 != 1.25 || snap.Load5 != 0.90 || snap.Load15 != 0.75 {
		t.Fatalf("unexpected load: %v %v %v", snap.Load1, snap.Load5, snap.Load15)
	}
	if snap.UptimeSeconds != 86405 {
		t.Fatalf("unexpected uptime: %d", snap.UptimeSeconds)
	}
	if snap.MemTotalBytes != 131072000*1024 {
		t.Fatalf("unexpected MemTotal: %d", snap.MemTotalBytes)
	}
	if snap.MemUsedBytes != (131072000-65536000)*1024 {
		t.Fatalf("unexpected MemUsed: %d", snap.MemUsedBytes)
	}
	if snap.Net.RxBytes != 50000000 || snap.Net.TxBytes != 25000000 {
		t.Fatalf("unexpected net counters (lo should be excluded): %+v", snap.Net)
	}
	if len(snap.Mounts) != 1 || snap.Mounts[0].MountPoint != "/" {
		t.Fatalf("unexpected mounts: %+v", snap.Mounts)
	}
	if len(snap.TopProcesses) != 2 || snap.TopProcesses[0].Command != "python3" {
		t.Fatalf("unexpected processes: %+v", snap.TopProcesses)
	}
	if len(snap.GPUs) != 2 || snap.GPUs[0].Name != "NVIDIA H100 80GB HBM3" || snap.GPUs[0].UtilPercent != 82 {
		t.Fatalf("unexpected GPUs: %+v", snap.GPUs)
	}
	if snap.SysInfo.GPUCount != 2 {
		t.Fatalf("expected GPUCount 2, got %d", snap.SysInfo.GPUCount)
	}
}
