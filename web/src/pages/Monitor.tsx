import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  Flame,
  HardDrive,
  RefreshCw,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client';
import { PerfDiagWorkbench } from '../components/monitor/PerfDiagWorkbench';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { useTheme } from '../stores/themeStore';
import type { MetricSample } from '../types';
import { formatBps, formatBytes, formatUptime, pct } from '../utils/format';

export const MonitorPage: React.FC = () => {
  const { overview, hosts } = useAppStore();
  const { locale, L } = useI18n();
  const { isDark } = useTheme();
  const [activeTab, setActiveTab] = useState<'overview' | 'perf'>('overview');
  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [perfTarget, setPerfTarget] = useState<{ hostId?: string; pid?: number | null; mode?: 'cpu' | 'memory' } | null>(null);
  const [minutes, setMinutes] = useState(30);
  const [history, setHistory] = useState<MetricSample[]>([]);
  const [refreshing, setRefreshing] = useState(false);

  const openPerfDiag = (hostId: string, mode: 'cpu' | 'memory' = 'cpu', pid: number | null = null) => {
    setPerfTarget({ hostId, mode, pid });
    setActiveTab('perf');
  };

  const hostRows = overview?.hosts || hosts.map((h) => ({ host: h, metric: undefined }));

  useEffect(() => {
    if (!selectedHostId && hostRows.length > 0) {
      setSelectedHostId(hostRows[0].host.id);
    }
  }, [hostRows, selectedHostId]);

  const loadHistory = async (hostId: string, mins: number) => {
    if (!hostId) return;
    try {
      const res = await api.get<{ history: MetricSample[] }>(
        `/api/monitor/hosts/${hostId}/history?minutes=${mins}`
      );
      setHistory(res.history || []);
    } catch {
      setHistory([]);
    }
  };

  useEffect(() => {
    if (selectedHostId) {
      void loadHistory(selectedHostId, minutes);
    }
  }, [selectedHostId, minutes, overview?.timestamp]);

  const selectedEntry = hostRows.find((r) => r.host.id === selectedHostId);
  const latestMetric = selectedEntry?.metric || history[history.length - 1];

  const chartData = history.map((m) => ({
    time: new Date(m.timestamp).toLocaleTimeString(locale === 'en' ? 'en-US' : 'zh-CN', { hour12: false }),
    cpu: m.cpuPercent,
    mem: pct(m.memUsedBytes, m.memTotalBytes),
    rxKB: Math.round((m.netRxBps || 0) / 1024),
    txKB: Math.round((m.netTxBps || 0) / 1024),
  }));

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await api.post('/api/monitor/refresh');
    } finally {
      setTimeout(() => setRefreshing(false), 500);
    }
  };

  const gridStroke = isDark ? '#1e293b' : '#e2e8f0';
  const axisStroke = isDark ? '#8b9bb4' : '#64748b';
  const tooltipStyle = {
    backgroundColor: isDark ? '#121824' : '#ffffff',
    borderColor: isDark ? '#31415a' : '#cbd5e1',
    color: isDark ? '#f1f5f9' : '#0f172a',
    fontSize: 13,
    borderRadius: 8,
  };

  return (
    <div className="ops-canvas flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-6 py-3.5">
        <div>
          <h1 style={{ color: 'var(--text-primary)' }} className="text-[18px] font-bold tracking-tight">
            {L('多机实时状态监控', 'Multi-Host Live Monitoring')}
          </h1>
          <p style={{ color: 'var(--text-muted)' }} className="mt-0.5 text-[12.5px]">
            {L(
              '无 Agent 集群监控与线上高 CPU（火焰图）/ 高内存泄漏深度排查工作台',
              'Agentless cluster monitoring with online High-CPU (Flame Graph) & Memory Leak profiling'
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[13px]">
            <button
              type="button"
              onClick={() => setActiveTab('overview')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                activeTab === 'overview'
                  ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Activity className="h-3.5 w-3.5" />
              {L('集群监控总览', 'Cluster Overview')}
            </button>
            <button
              type="button"
              onClick={() => {
                if (selectedHostId && !perfTarget) {
                  setPerfTarget({ hostId: selectedHostId, mode: 'cpu' });
                }
                setActiveTab('perf');
              }}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                activeTab === 'perf'
                  ? 'bg-[var(--bg-surface)] text-orange-400 shadow-sm'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Flame className="h-3.5 w-3.5" />
              {L('高 CPU / 内存排查', 'CPU & Memory Profiler')}
            </button>
          </div>

          {activeTab === 'overview' && (
            <button
              onClick={handleRefresh}
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-strong)',
                color: 'var(--text-secondary)',
              }}
              className="flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[13px] font-medium hover:border-sky-500/50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin text-sky-400' : ''}`} />
              {L('立即采样', 'Sample Now')}
            </button>
          )}
        </div>
      </div>

      {activeTab === 'perf' ? (
        <div className="flex min-h-0 flex-1 overflow-hidden p-4">
          <PerfDiagWorkbench
            initialHostId={perfTarget?.hostId || selectedHostId}
            initialPid={perfTarget?.pid ?? null}
            initialMode={perfTarget?.mode}
            onConsumeInitialTarget={() => setPerfTarget(null)}
          />
        </div>
      ) : (
        <div className="flex-1 overflow-y-auto p-6">

      {/* All Hosts Real-Time Table */}
      <div className="ops-card mb-6 overflow-hidden rounded-xl">
        <div className="max-h-[300px] overflow-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="ops-table-head sticky top-0 z-10 border-b text-[12.5px] font-medium">
              <tr>
                <th className="px-4 py-2.5">{L('主机', 'Host')}</th>
                <th className="px-3 py-2.5">CPU</th>
                <th className="px-3 py-2.5">{L('内存', 'Memory')}</th>
                <th className="px-3 py-2.5">{L('磁盘', 'Disk')}</th>
                <th className="px-3 py-2.5">{L('网络 ↓/↑', 'Net ↓/↑')}</th>
                <th className="px-3 py-2.5">Load (1/5/15)</th>
                <th className="px-3 py-2.5">GPU</th>
                <th className="px-3 py-2.5">{L('运行时长', 'Uptime')}</th>
                <th className="px-3 py-2.5 text-right">{L('排查', 'Diagnose')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {hostRows.map(({ host, metric }) => {
                const mPct = metric ? pct(metric.memUsedBytes, metric.memTotalBytes) : 0;
                const dPct = metric ? pct(metric.diskUsedBytes, metric.diskTotalBytes) : 0;
                const isSelected = host.id === selectedHostId;
                return (
                  <tr
                    key={host.id}
                    onClick={() => setSelectedHostId(host.id)}
                    className={`cursor-pointer ${
                      isSelected ? 'bg-sky-500/10' : 'hover:bg-slate-800/30'
                    }`}
                  >
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                            host.status === 'online' ? 'bg-emerald-500' : 'bg-rose-500'
                          }`}
                        />
                        <div>
                          <div style={{ color: 'var(--text-primary)' }} className="font-semibold">
                            {host.name}
                          </div>
                          <div style={{ color: 'var(--text-muted)' }} className="font-mono text-[12px]">
                            {host.host}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono font-medium text-sky-400">
                      {metric ? `${metric.cpuPercent.toFixed(1)}%` : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono" style={{ color: 'var(--text-secondary)' }}>
                      {metric ? `${mPct}% (${formatBytes(metric.memUsedBytes)})` : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono" style={{ color: 'var(--text-secondary)' }}>
                      {metric ? `${dPct}%` : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
                      {metric ? `${formatBps(metric.netRxBps)} / ${formatBps(metric.netTxBps)}` : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
                      {metric
                        ? `${metric.load1.toFixed(2)} ${metric.load5.toFixed(2)} ${metric.load15.toFixed(2)}`
                        : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-amber-400">
                      {metric?.gpus?.length ? L(`${metric.gpus.length} 卡`, `${metric.gpus.length} GPU`) : '-'}
                    </td>
                    <td className="px-3 py-2.5 font-mono" style={{ color: 'var(--text-muted)' }}>
                      {metric ? formatUptime(metric.uptimeSeconds) : '-'}
                    </td>
                    <td className="px-3 py-2.5 text-right" onClick={(ev) => ev.stopPropagation()}>
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => openPerfDiag(host.id, 'cpu')}
                          className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-400 hover:bg-sky-500/20"
                        >
                          CPU
                        </button>
                        <button
                          type="button"
                          onClick={() => openPerfDiag(host.id, 'memory')}
                          className="rounded border border-indigo-500/35 bg-indigo-500/10 px-2 py-0.5 text-[11px] font-medium text-indigo-400 hover:bg-indigo-500/20"
                        >
                          {L('内存', 'Mem')}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Host Deep Telemetry */}
      {selectedEntry && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-sky-400" />
              <h2 style={{ color: 'var(--text-primary)' }} className="text-[15px] font-semibold">
                {L('节点详情', 'Node Details')} · {selectedEntry.host.name} (
                {selectedEntry.host.osInfo || selectedEntry.host.host})
              </h2>
            </div>
            <div
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              className="flex items-center gap-1 rounded-lg border p-1 text-[12.5px]"
            >
              {[
                { m: 15, label: L('15分钟', '15m') },
                { m: 30, label: L('30分钟', '30m') },
                { m: 60, label: L('1小时', '1h') },
                { m: 360, label: L('6小时', '6h') },
              ].map((opt) => (
                <button
                  key={opt.m}
                  onClick={() => setMinutes(opt.m)}
                  className={`rounded-md px-2.5 py-1 font-medium ${
                    minutes === opt.m
                      ? 'ops-btn-primary'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="ops-card rounded-xl p-4">
              <div className="mb-3 flex items-center gap-2 text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                <Cpu className="h-4 w-4 text-sky-400" />
                {L('CPU & 内存使用率趋势 (%)', 'CPU & Memory Usage (%)')}
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} />
                    <XAxis dataKey="time" stroke={axisStroke} fontSize={11} />
                    <YAxis domain={[0, 100]} stroke={axisStroke} fontSize={11} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#0ea5e9" fill="#0ea5e925" strokeWidth={2} />
                    <Area type="monotone" dataKey="mem" name={L('内存 %', 'RAM %')} stroke="#6366f1" fill="#6366f120" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="ops-card rounded-xl p-4">
              <div className="mb-3 flex items-center gap-2 text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                <Activity className="h-4 w-4 text-emerald-500" />
                {L('网络实时吞吐 (KB/s)', 'Network Throughput (KB/s)')}
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} />
                    <XAxis dataKey="time" stroke={axisStroke} fontSize={11} />
                    <YAxis stroke={axisStroke} fontSize={11} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Area type="monotone" dataKey="rxKB" name={L('下行 RX (KB/s)', 'RX (KB/s)')} stroke="#10b981" fill="#10b98122" strokeWidth={2} />
                    <Area type="monotone" dataKey="txKB" name={L('上行 TX (KB/s)', 'TX (KB/s)')} stroke="#f59e0b" fill="#f59e0b22" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* GPU Cards */}
          {latestMetric?.gpus && latestMetric.gpus.length > 0 && (
            <div className="ops-card rounded-xl border-amber-500/30 p-4">
              <div className="mb-3 flex items-center gap-2 text-[13.5px] font-semibold text-amber-400">
                <Zap className="h-4 w-4" />
                {L(
                  `NVIDIA GPU 实时遥测 (${latestMetric.gpus.length} 卡)`,
                  `NVIDIA GPU Live Telemetry (${latestMetric.gpus.length} GPUs)`
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
                {latestMetric.gpus.map((g) => (
                  <div
                    key={g.index}
                    style={{ backgroundColor: 'var(--bg-surface-subtle)', borderColor: 'var(--border-subtle)' }}
                    className="rounded-lg border p-3.5 text-[13px]"
                  >
                    <div style={{ color: 'var(--text-primary)' }} className="font-semibold">
                      GPU {g.index} · {g.name}
                    </div>
                    <div style={{ color: 'var(--text-secondary)' }} className="mt-2 space-y-1 font-mono text-[12.5px]">
                      <div>
                        {L('利用率', 'Util')}: {g.utilPercent}%
                      </div>
                      <div>
                        {L('显存', 'VRAM')}: {g.memUsedMB} / {g.memTotalMB} MB
                      </div>
                      <div>
                        {L('温度', 'Temp')}: {g.tempC}°C · {L('功耗', 'Power')}: {g.powerW}W / {g.powerLimitW}W
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Mounts & Top Processes */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="ops-card rounded-xl p-4">
              <div className="mb-3 flex items-center gap-2 text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                <HardDrive className="h-4 w-4 text-sky-400" />
                {L('磁盘挂载点', 'Disk Mounts')}
              </div>
              <div className="max-h-60 space-y-2.5 overflow-y-auto pr-1 text-[13px]">
                {(latestMetric?.mounts || []).map((m) => (
                  <div
                    key={`${m.device}-${m.mountPoint}`}
                    style={{ backgroundColor: 'var(--bg-surface-subtle)' }}
                    className="rounded-lg p-3"
                  >
                    <div className="mb-1.5 flex justify-between font-mono text-[12.5px]">
                      <span style={{ color: 'var(--text-primary)' }}>{m.mountPoint}</span>
                      <span style={{ color: 'var(--text-muted)' }}>
                        {formatBytes(m.usedBytes)} / {formatBytes(m.totalBytes)} ({m.usedPct.toFixed(1)}%)
                      </span>
                    </div>
                    <div
                      style={{ backgroundColor: 'var(--bg-surface)' }}
                      className="h-1.5 overflow-hidden rounded-full"
                    >
                      <div
                        className={`h-full rounded-full ${m.usedPct > 85 ? 'bg-rose-500' : 'bg-sky-500'}`}
                        style={{ width: `${Math.min(100, m.usedPct)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="ops-card rounded-xl p-4">
              <div className="mb-3 text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                {L('Top 进程快照', 'Top Processes')}
              </div>
              <div className="max-h-60 overflow-auto">
                <table className="w-full text-left font-mono text-[12.5px]">
                  <thead className="ops-table-head sticky top-0">
                    <tr>
                      <th className="py-1.5 pr-2">PID</th>
                      <th className="py-1.5 pr-2">USER</th>
                      <th className="py-1.5 pr-2">CPU%</th>
                      <th className="py-1.5 pr-2">MEM%</th>
                      <th className="py-1.5">CMD</th>
                      <th className="py-1.5 text-right">{L('下钻', 'Inspect')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {(latestMetric?.topProcesses || []).map((p, idx) => (
                      <tr key={`${p.pid}-${idx}`}>
                        <td className="py-1.5 pr-2" style={{ color: 'var(--text-muted)' }}>{p.pid}</td>
                        <td className="py-1.5 pr-2" style={{ color: 'var(--text-secondary)' }}>{p.user}</td>
                        <td className="py-1.5 pr-2 text-sky-400">{p.cpuPct.toFixed(1)}</td>
                        <td className="py-1.5 pr-2" style={{ color: 'var(--text-secondary)' }}>{p.memPct.toFixed(1)}</td>
                        <td className="max-w-[160px] truncate py-1.5" style={{ color: 'var(--text-primary)' }}>{p.command}</td>
                        <td className="py-1.5 text-right">
                          <button
                            type="button"
                            onClick={() => openPerfDiag(selectedEntry.host.id, p.memPct > p.cpuPct ? 'memory' : 'cpu', p.pid)}
                            className="rounded border border-[var(--border-subtle)] px-1.5 py-0.5 font-sans text-[11px] text-orange-400 hover:border-orange-500/50 hover:bg-orange-500/10"
                          >
                            {L('深挖', 'Profile')}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
        </div>
      )}
    </div>
  );
};
