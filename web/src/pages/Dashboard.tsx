import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  Cpu,
  FolderUp,
  HardDrive,
  Plus,
  RefreshCw,
  Server,
  Terminal as TerminalIcon,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import type { AuditLog, TaskRun } from '../types';
import { formatBps, formatBytes, formatTime, pct } from '../utils/format';

export const Dashboard: React.FC = () => {
  const { overview, hosts, openTerminalHosts, setPreselectedHostIds, refreshInventory } = useAppStore();
  const { L } = useI18n();
  const [recentTasks, setRecentTasks] = useState<TaskRun[]>([]);
  const [recentAudit, setRecentAudit] = useState<AuditLog[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    void api.get<TaskRun[]>('/api/tasks').then((d) => setRecentTasks((d || []).slice(0, 6))).catch(() => {});
    void api.get<AuditLog[]>('/api/audit-logs?limit=8').then((d) => setRecentAudit(d || [])).catch(() => {});
  }, []);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await api.post('/api/monitor/refresh');
      await refreshInventory();
    } finally {
      setTimeout(() => setRefreshing(false), 600);
    }
  };

  const hostRows = overview?.hosts || hosts.map((h) => ({ host: h, metric: undefined }));
  const totalHosts = overview?.totalHosts ?? hosts.length;
  const onlineHosts = overview?.onlineHosts ?? hosts.filter((h) => h.status === 'online').length;
  const memPct = pct(overview?.usedMemBytes || 0, overview?.totalMemBytes || 0);

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">{L('集群总览', 'Cluster Overview')}</h1>
          <p className="text-xs text-slate-400">
            {L(
              '实时掌握多机算力状态，一键直达多窗同步终端、文件同步分发与批量部署',
              'Real-time cluster telemetry with one-click access to Sync Terminal, Multi-Host Upload, and Batch Deployment'
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleRefresh}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin text-cyan-400' : ''}`} />
            {L('刷新监控', 'Refresh')}
          </button>
          <button
            onClick={() => {
              const online = hosts.filter((h) => h.status === 'online');
              openTerminalHosts(online.length > 0 ? online.slice(0, 9) : hosts.slice(0, 9), true);
              navigate('/terminal');
            }}
            disabled={hosts.length === 0}
            className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-40"
          >
            <TerminalIcon className="h-3.5 w-3.5" />
            {L('一键打开全集群同步终端', 'Open Cluster Sync Terminal')}
          </button>
          <button
            onClick={() => navigate('/hosts')}
            className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
          >
            <Plus className="h-3.5 w-3.5" />
            {L('纳管主机', 'Add Host')}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{L('在线节点', 'Online Nodes')}</span>
            <Server className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-emerald-400">{onlineHosts}</span>
            <span className="text-sm text-slate-500">/ {totalHosts} {L('台', 'nodes')}</span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-emerald-500 transition-all"
              style={{ width: `${totalHosts ? (onlineHosts / totalHosts) * 100 : 0}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{L('集群 CPU 算力', 'Cluster CPU')}</span>
            <Cpu className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-white">{overview?.avgCpuPercent?.toFixed(1) ?? '0.0'}%</span>
            <span className="text-xs text-slate-400">{overview?.totalCpuCores ?? 0} Cores</span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-cyan-500 transition-all"
              style={{ width: `${Math.min(100, overview?.avgCpuPercent ?? 0)}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{L('集群总内存', 'Cluster Memory')}</span>
            <HardDrive className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-white">{memPct.toFixed(1)}%</span>
            <span className="text-xs text-slate-400">
              {formatBytes(overview?.usedMemBytes)} / {formatBytes(overview?.totalMemBytes)}
            </span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
            <div className="h-full rounded-full bg-indigo-500 transition-all" style={{ width: `${memPct}%` }} />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{L('NVIDIA GPU 资源', 'NVIDIA GPUs')}</span>
            <Zap className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-amber-300">{overview?.totalGpus ?? 0}</span>
            <span className="text-xs text-slate-400">{L('张加速卡在线检测', 'GPUs detected')}</span>
          </div>
          <div className="mt-2 text-[11px] text-slate-500">
            {L('支持自动识别 nvidia-smi 显存与温度', 'Auto-detects VRAM, utilization & temp via nvidia-smi')}
          </div>
        </div>
      </div>

      {/* Host Health Matrix */}
      <div className="mb-6 rounded-xl border border-slate-800 bg-[#101725]">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Activity className="h-4 w-4 text-cyan-400" />
            {L('实时节点矩阵', 'Live Node Matrix')}
          </div>
          <span className="font-mono text-[11px] text-slate-500">
            {overview?.timestamp
              ? `${L('更新于', 'Updated')} ${formatTime(overview.timestamp)}`
              : L('等待采集...', 'Waiting for metrics...')}
          </span>
        </div>

        {hostRows.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-center">
            <Server className="mb-3 h-10 w-10 text-slate-700" />
            <p className="text-sm font-medium text-slate-300">{L('尚未添加任何服务器', 'No servers added yet')}</p>
            <p className="mt-1 text-xs text-slate-500">
              {L(
                '前往「主机与集群」单台添加或批量导入服务器，即可开始全 Web 管控',
                'Go to Hosts & Clusters to add or batch-import servers and start managing from the Web'
              )}
            </p>
            <button
              onClick={() => navigate('/hosts')}
              className="mt-4 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500"
            >
              {L('立即添加服务器', 'Add Server Now')}
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 p-4 md:grid-cols-2 xl:grid-cols-3">
            {hostRows.map(({ host, metric }) => {
              const mPct = metric ? pct(metric.memUsedBytes, metric.memTotalBytes) : 0;
              const dPct = metric ? pct(metric.diskUsedBytes, metric.diskTotalBytes) : 0;
              return (
                <div
                  key={host.id}
                  className="rounded-xl border border-slate-800/90 bg-[#0d1421] p-3.5 transition-colors hover:border-slate-700"
                >
                  <div className="mb-2.5 flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                            host.status === 'online'
                              ? 'bg-emerald-400 shadow-sm shadow-emerald-400/70'
                              : host.status === 'offline'
                              ? 'bg-rose-500'
                              : 'bg-slate-500'
                          }`}
                        />
                        <span className="truncate text-sm font-semibold text-white">{host.name}</span>
                        {host.gpuCount > 0 && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            {host.gpuCount} GPU
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                        {host.username}@{host.host}:{host.port}
                        {host.clusterName ? ` · ${host.clusterName}` : ''}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        title={L('打开终端', 'Open Terminal')}
                        onClick={() => {
                          openTerminalHosts([host], false);
                          navigate('/terminal');
                        }}
                        className="rounded-md bg-slate-800 p-1.5 text-slate-300 hover:bg-cyan-600 hover:text-white"
                      >
                        <TerminalIcon className="h-3.5 w-3.5" />
                      </button>
                      <button
                        title={L('文件上传', 'File Upload')}
                        onClick={() => {
                          setPreselectedHostIds([host.id]);
                          navigate('/files');
                        }}
                        className="rounded-md bg-slate-800 p-1.5 text-slate-300 hover:bg-blue-600 hover:text-white"
                      >
                        <FolderUp className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {metric ? (
                    <div className="space-y-2 text-[11px]">
                      <div>
                        <div className="mb-0.5 flex justify-between font-mono text-slate-400">
                          <span>CPU ({host.cpuCores || '-'}c)</span>
                          <span className="text-cyan-300">{metric.cpuPercent.toFixed(1)}%</span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div className="h-full bg-cyan-500" style={{ width: `${metric.cpuPercent}%` }} />
                        </div>
                      </div>
                      <div>
                        <div className="mb-0.5 flex justify-between font-mono text-slate-400">
                          <span>{L('内存', 'RAM')}</span>
                          <span className="text-indigo-300">
                            {formatBytes(metric.memUsedBytes)} / {formatBytes(metric.memTotalBytes)} ({mPct}%)
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div className="h-full bg-indigo-500" style={{ width: `${mPct}%` }} />
                        </div>
                      </div>
                      <div className="flex items-center justify-between pt-1 font-mono text-[10px] text-slate-400">
                        <span>{L('磁盘', 'Disk')} {dPct}%</span>
                        <span>
                          ↓{formatBps(metric.netRxBps)} ↑{formatBps(metric.netTxBps)}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-lg bg-slate-900/70 px-2.5 py-2 text-[11px] text-slate-500">
                      {host.lastError
                        ? `${L('连接异常', 'Error')}: ${host.lastError.slice(0, 70)}`
                        : L('等待首次指标采集...', 'Waiting for initial probe...')}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Bottom Two Columns: Recent Tasks & Audit */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">{L('最近批量任务', 'Recent Batch Tasks')}</h2>
            <button onClick={() => navigate('/tasks')} className="text-xs text-cyan-400 hover:underline">
              {L('查看全部', 'View All')}
            </button>
          </div>
          {recentTasks.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500">{L('暂无批量执行记录', 'No batch task runs yet')}</div>
          ) : (
            <div className="space-y-2">
              {recentTasks.map((t) => (
                <div
                  key={t.id}
                  onClick={() => navigate('/tasks')}
                  className="flex cursor-pointer items-center justify-between rounded-lg bg-slate-900/60 px-3 py-2 text-xs hover:bg-slate-800/70"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-slate-200">{t.name}</div>
                    <div className="text-[11px] text-slate-500">
                      {t.createdBy} · {formatTime(t.startedAt)}
                    </div>
                  </div>
                  <div className="ml-3 flex shrink-0 items-center gap-2 font-mono text-[11px]">
                    <span className="text-emerald-400">{t.successNum} {L('成功', 'ok')}</span>
                    {t.failedNum > 0 && <span className="text-rose-400">{t.failedNum} {L('失败', 'fail')}</span>}
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">{t.status}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">{L('最新操作审计', 'Recent Audit Logs')}</h2>
            <button onClick={() => navigate('/audit')} className="text-xs text-cyan-400 hover:underline">
              {L('查看全部', 'View All')}
            </button>
          </div>
          {recentAudit.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500">{L('暂无审计日志', 'No audit logs yet')}</div>
          ) : (
            <div className="space-y-2">
              {recentAudit.map((a) => (
                <div key={a.id} className="flex items-center justify-between rounded-lg bg-slate-900/60 px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <span className="font-mono text-cyan-300">{a.action}</span>
                    <span className="mx-1.5 text-slate-600">·</span>
                    <span className="truncate text-slate-300">{a.targetSummary}</span>
                  </div>
                  <span className="ml-2 shrink-0 font-mono text-[10px] text-slate-500">{formatTime(a.createdAt)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
