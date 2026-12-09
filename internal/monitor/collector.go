package monitor

import (
	"context"
	"time"

	"webops/internal/db"
	"webops/internal/model"
)

type CPUTicks struct {
	Total uint64
	Idle  uint64
}

type NetCounters struct {
	RxBytes uint64
	TxBytes uint64
}

type RawSnapshot struct {
	Timestamp     time.Time
	CPU           CPUTicks
	Net           NetCounters
	Load1         float64
	Load5         float64
	Load15        float64
	MemTotalBytes uint64
	MemUsedBytes  uint64
	SwapTotal     uint64
	SwapUsed      uint64
	DiskTotal     uint64
	DiskUsed      uint64
	UptimeSeconds uint64
	Mounts        []model.DiskMount
	GPUs          []model.GPUMetric
	TopProcesses  []model.ProcessInfo
	SysInfo       db.HostSystemInfo
}

// MetricCollector abstracts node telemetry collection.
// Phase 1 uses SSHCollector (agentless); Phase 2 can plug in an AgentCollector.
type MetricCollector interface {
	Collect(ctx context.Context, host *model.Host) (*RawSnapshot, error)
}
