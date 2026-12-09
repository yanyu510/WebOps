import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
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
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import type { MetricSample } from '../types';
import { formatBps, formatBytes, formatUptime, pct } from '../utils/format';

export const MonitorPage: React.FC = () => {
  const { overview, hosts } = useAppStore();
  const { locale, L } = useI18n();
  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [minutes, setMinutes] = useState(30);
  const [history, setHistory] = useState<MetricSample[]>([]);
  const [refreshing, setRefreshing] = useState(false);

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
      setTimeout(() => setRefreshing(false), 600);
    }
  };

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">{L('多机实时状态监控', 'Multi-Host Live Monitoring')}</h1>
          <p className="text-xs text-slate-400">
            {L(
              '无 Agent 轻量探针实时采集集群 CPU、内存、磁盘、网络吞吐、负载、进程与 NVIDIA GPU 状态',
              'Agentless lightweight SSH probes collecting CPU, RAM, disk, network throughput, load, processes, and NVIDIA GPU telemetry'
            )}
          </p>
        </div>
        <button
          onClick={handleRefresh}
          className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin text-cyan-400' : ''}`} />
          {L('立即采样', 'Sample Now')}
        </button>
      </div>

      {/* All Hosts Real-Time Table */}
      <div className="mb-6 overflow-x-auto rounded-xl border border-slate-800 bg-[#101725]">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#0d1320] text-[11px] text-slate-400">
            <tr>
              <th className="px-4 py-2.5">{L('主机', 'Host')}</th>
              <th className="px-3 py-2.5">CPU</th>
              <th className="px-3 py-2.5">{L('内存', 'Memory')}</th>
              <th className="px-3 py-2.5">{L('磁盘', 'Disk')}</th>
              <th className="px-3 py-2.5">{L('网络 ↓/↑', 'Net ↓/↑')}</th>
              <th className="px-3 py-2.5">Load (1/5/15)</th>
              <th className="px-3 py-2.5">GPU</th>
              <th className="px-3 py-2.5">{L('运行时长', 'Uptime')}</th>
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
                  className={`cursor-pointer transition-colors ${
                    isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'
                  }`}
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 rounded-full ${
                          host.status === 'online' ? 'bg-emerald-400' : 'bg-rose-500'
                        }`}
                      />
                      <div>
                        <div className="font-semibold text-white">{host.name}</div>
                        <div className="font-mono text-[10px] text-slate-500">{host.host}</div>
                      </div>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-cyan-300">
                    {metric ? `${metric.cpuPercent.toFixed(1)}%` : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-indigo-300">
                    {metric ? `${mPct}% (${formatBytes(metric.memUsedBytes)})` : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-300">
                    {metric ? `${dPct}%` : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                    {metric ? `${formatBps(metric.netRxBps)} / ${formatBps(metric.netTxBps)}` : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                    {metric
                      ? `${metric.load1.toFixed(2)} ${metric.load5.toFixed(2)} ${metric.load15.toFixed(2)}`
                      : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-amber-300">
                    {metric?.gpus?.length ? L(`${metric.gpus.length} 卡`, `${metric.gpus.length} GPU`) : '-'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-400">
                    {metric ? formatUptime(metric.uptimeSeconds) : '-'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Selected Host Deep Telemetry */}
      {selectedEntry && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-white">
                {L('节点详情', 'Node Details')} · {selectedEntry.host.name} (
                {selectedEntry.host.osInfo || selectedEntry.host.host})
              </h2>
            </div>
            <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
              {[
                { m: 15, label: L('15分钟', '15m') },
                { m: 30, label: L('30分钟', '30m') },
                { m: 60, label: L('1小时', '1h') },
                { m: 360, label: L('6小时', '6h') },
              ].map((opt) => (
                <button
                  key={opt.m}
                  onClick={() => setMinutes(opt.m)}
                  className={`rounded px-2.5 py-1 ${
                    minutes === opt.m ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
              <div className="mb-3 flex items-center gap-2 text-xs font-semibold text-slate-200">
                <Cpu className="h-3.5 w-3.5 text-cyan-400" />
                {L('CPU & 内存使用率趋势 (%)', 'CPU & Memory Usage (%)')}
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" fontSize={10} />
                    <YAxis domain={[0, 100]} stroke="#64748b" fontSize={10} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#22d3ee" fill="#22d3ee25" strokeWidth={2} />
                    <Area type="monotone" dataKey="mem" name={L('内存 %', 'RAM %')} stroke="#818cf8" fill="#818cf825" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
              <div className="mb-3 flex items-center gap-2 text-xs font-semibold text-slate-200">
                <Activity className="h-3.5 w-3.5 text-emerald-400" />
                {L('网络实时吞吐 (KB/s)', 'Network Throughput (KB/s)')}
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" fontSize={10} />
                    <YAxis stroke="#64748b" fontSize={10} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="rxKB" name={L('下行 RX (KB/s)', 'RX (KB/s)')} stroke="#34d399" fill="#34d39925" strokeWidth={2} />
                    <Area type="monotone" dataKey="txKB" name={L('上行 TX (KB/s)', 'TX (KB/s)')} stroke="#f59e0b" fill="#f59e0b25" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* GPU Cards (when detected) */}
          {latestMetric?.gpus && latestMetric.gpus.length > 0 && (
            <div className="rounded-xl border border-amber-500/30 bg-[#101725] p-4">
              <div className="mb-3 flex items-center gap-2 text-xs font-semibold text-amber-300">
                <Zap className="h-4 w-4" />
                {L(
                  `NVIDIA GPU 实时遥测 (${latestMetric.gpus.length} 卡)`,
                  `NVIDIA GPU Live Telemetry (${latestMetric.gpus.length} GPUs)`
                )}
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
                {latestMetric.gpus.map((g) => (
                  <div key={g.index} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs">
                    <div className="font-semibold text-white">
                      GPU {g.index} · {g.name}
                    </div>
                    <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-300">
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
            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
              <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-slate-200">
                <HardDrive className="h-3.5 w-3.5 text-slate-400" />
                {L('磁盘挂载点', 'Disk Mounts')}
              </div>
              <div className="space-y-2 text-xs">
                {(latestMetric?.mounts || []).map((m) => (
                  <div key={`${m.device}-${m.mountPoint}`} className="rounded-lg bg-slate-900/60 p-2.5">
                    <div className="mb-1 flex justify-between font-mono text-[11px]">
                      <span className="text-slate-200">{m.mountPoint}</span>
                      <span className="text-slate-400">
                        {formatBytes(m.usedBytes)} / {formatBytes(m.totalBytes)} ({m.usedPct.toFixed(1)}%)
                      </span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                      <div className="h-full bg-cyan-500" style={{ width: `${Math.min(100, m.usedPct)}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
              <div className="mb-2.5 text-xs font-semibold text-slate-200">
                {L('Top 进程快照', 'Top Processes')}
              </div>
              <div className="max-h-56 overflow-auto">
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="text-slate-500">
                    <tr>
                      <th className="py-1">PID</th>
                      <th className="py-1">USER</th>
                      <th className="py-1">CPU%</th>
                      <th className="py-1">MEM%</th>
                      <th className="py-1">CMD</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50 text-slate-300">
                    {(latestMetric?.topProcesses || []).map((p, idx) => (
                      <tr key={`${p.pid}-${idx}`}>
                        <td className="py-1 text-slate-400">{p.pid}</td>
                        <td className="py-1">{p.user}</td>
                        <td className="py-1 text-cyan-300">{p.cpuPct.toFixed(1)}</td>
                        <td className="py-1 text-indigo-300">{p.memPct.toFixed(1)}</td>
                        <td className="max-w-[160px] truncate py-1">{p.command}</td>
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
  );
};
