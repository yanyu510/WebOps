package monitor

import (
	"context"
	"math"
	"sync"
	"time"

	"webops/internal/db"
	"webops/internal/model"
)

type HostOverview struct {
	Host   *model.Host         `json:"host"`
	Metric *model.MetricSample `json:"metric,omitempty"`
}

type OverviewPayload struct {
	Timestamp     time.Time      `json:"timestamp"`
	TotalHosts    int            `json:"totalHosts"`
	OnlineHosts   int            `json:"onlineHosts"`
	OfflineHosts  int            `json:"offlineHosts"`
	TotalCPUCores int            `json:"totalCpuCores"`
	TotalMemBytes uint64         `json:"totalMemBytes"`
	UsedMemBytes  uint64         `json:"usedMemBytes"`
	TotalGPUs     int            `json:"totalGpus"`
	AvgCPUPercent float64        `json:"avgCpuPercent"`
	Hosts         []HostOverview `json:"hosts"`
}

type prevState struct {
	ts  time.Time
	cpu CPUTicks
	net NetCounters
}

type Scheduler struct {
	store     *db.Store
	collector MetricCollector
	interval  time.Duration
	retention time.Duration

	mu     sync.RWMutex
	prev   map[string]prevState
	latest map[string]*model.MetricSample

	subMu sync.RWMutex
	subs  map[chan *OverviewPayload]struct{}

	stopC    chan struct{}
	triggerC chan struct{}
}

func NewScheduler(store *db.Store, collector MetricCollector, interval, retention time.Duration) *Scheduler {
	if interval < 3*time.Second {
		interval = 10 * time.Second
	}
	if retention < time.Hour {
		retention = 24 * time.Hour
	}
	return &Scheduler{
		store:     store,
		collector: collector,
		interval:  interval,
		retention: retention,
		prev:      make(map[string]prevState),
		latest:    make(map[string]*model.MetricSample),
		subs:      make(map[chan *OverviewPayload]struct{}),
		stopC:     make(chan struct{}),
		triggerC:  make(chan struct{}, 1),
	}
}

func (s *Scheduler) Start() {
	go s.loop()
}

func (s *Scheduler) Stop() {
	close(s.stopC)
}

func (s *Scheduler) TriggerNow() {
	select {
	case s.triggerC <- struct{}{}:
	default:
	}
}

func (s *Scheduler) Subscribe() (chan *OverviewPayload, func()) {
	ch := make(chan *OverviewPayload, 8)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	unsub := func() {
		s.subMu.Lock()
		delete(s.subs, ch)
		s.subMu.Unlock()
	}
	return ch, unsub
}

func (s *Scheduler) broadcast(payload *OverviewPayload) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- payload:
		default:
		}
	}
}

func (s *Scheduler) GetLatest(hostID string) *model.MetricSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.latest[hostID]
}

func (s *Scheduler) BuildOverview() (*OverviewPayload, error) {
	hosts, err := s.store.ListHosts("")
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	p := &OverviewPayload{
		Timestamp:  time.Now().UTC(),
		TotalHosts: len(hosts),
		Hosts:      make([]HostOverview, 0, len(hosts)),
	}

	var cpuSum float64
	var cpuCount int
	for _, h := range hosts {
		m := s.latest[h.ID]
		if h.Status == "online" {
			p.OnlineHosts++
		} else if h.Status == "offline" {
			p.OfflineHosts++
		}
		p.TotalCPUCores += h.CPUCores
		p.TotalMemBytes += h.MemTotalBytes
		p.TotalGPUs += h.GPUCount
		if m != nil {
			p.UsedMemBytes += m.MemUsedBytes
			cpuSum += m.CPUPercent
			cpuCount++
		}
		p.Hosts = append(p.Hosts, HostOverview{
			Host:   h,
			Metric: m,
		})
	}
	if cpuCount > 0 {
		p.AvgCPUPercent = math.Round((cpuSum/float64(cpuCount))*10) / 10
	}
	return p, nil
}

func (s *Scheduler) loop() {
	// Initial quick collection shortly after boot
	select {
	case <-time.After(1 * time.Second):
		s.pollAll()
	case <-s.stopC:
		return
	}

	ticker := time.NewTicker(s.interval)
	pruneTicker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	defer pruneTicker.Stop()

	for {
		select {
		case <-s.stopC:
			return
		case <-ticker.C:
			s.pollAll()
		case <-s.triggerC:
			s.pollAll()
		case <-pruneTicker.C:
			_ = s.store.PruneOldMetrics(time.Now().UTC().Add(-s.retention))
		}
	}
}

func (s *Scheduler) pollAll() {
	hosts, err := s.store.ListHosts("")
	if err != nil || len(hosts) == 0 {
		return
	}

	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Add(1)
		go func(h *model.Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s.pollHost(h)
		}(host)
	}
	wg.Wait()

	if overview, err := s.BuildOverview(); err == nil {
		s.broadcast(overview)
	}
}

func (s *Scheduler) pollHost(host *model.Host) {
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()

	raw, err := s.collector.Collect(ctx, host)
	if err != nil {
		_ = s.store.UpdateHostStatus(host.ID, "offline", err.Error(), nil)
		return
	}

	sample := s.computeSample(host.ID, raw)
	_ = s.store.UpdateHostStatus(host.ID, "online", "", &raw.SysInfo)
	_ = s.store.InsertMetricSample(sample)

	s.mu.Lock()
	s.latest[host.ID] = sample
	s.mu.Unlock()
}

func (s *Scheduler) computeSample(hostID string, raw *RawSnapshot) *model.MetricSample {
	s.mu.Lock()
	prev, hasPrev := s.prev[hostID]
	s.prev[hostID] = prevState{
		ts:  raw.Timestamp,
		cpu: raw.CPU,
		net: raw.Net,
	}
	s.mu.Unlock()

	var cpuPct, rxBps, txBps float64
	if hasPrev {
		dt := raw.Timestamp.Sub(prev.ts).Seconds()
		if dt > 0 {
			if raw.CPU.Total > prev.cpu.Total {
				dTotal := float64(raw.CPU.Total - prev.cpu.Total)
				dIdle := float64(0)
				if raw.CPU.Idle >= prev.cpu.Idle {
					dIdle = float64(raw.CPU.Idle - prev.cpu.Idle)
				}
				cpuPct = (1.0 - dIdle/dTotal) * 100.0
				if cpuPct < 0 {
					cpuPct = 0
				}
				if cpuPct > 100 {
					cpuPct = 100
				}
				cpuPct = math.Round(cpuPct*10) / 10
			}
			if raw.Net.RxBytes >= prev.net.RxBytes {
				rxBps = float64(raw.Net.RxBytes-prev.net.RxBytes) / dt
			}
			if raw.Net.TxBytes >= prev.net.TxBytes {
				txBps = float64(raw.Net.TxBytes-prev.net.TxBytes) / dt
			}
		}
	}

	return &model.MetricSample{
		HostID:        hostID,
		Timestamp:     raw.Timestamp,
		CPUPercent:    cpuPct,
		Load1:         raw.Load1,
		Load5:         raw.Load5,
		Load15:        raw.Load15,
		MemUsedBytes:  raw.MemUsedBytes,
		MemTotalBytes: raw.MemTotalBytes,
		SwapUsedBytes: raw.SwapUsed,
		SwapTotal:     raw.SwapTotal,
		DiskUsedBytes: raw.DiskUsed,
		DiskTotal:     raw.DiskTotal,
		NetRxBps:      math.Round(rxBps),
		NetTxBps:      math.Round(txBps),
		UptimeSeconds: raw.UptimeSeconds,
		GPUs:          raw.GPUs,
		Mounts:        raw.Mounts,
		TopProcesses:  raw.TopProcesses,
	}
}
