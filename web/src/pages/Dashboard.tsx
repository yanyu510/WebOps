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
import { toast } from '../stores/feedbackStore';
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
      toast.success(L('已触发集群指标刷新', 'Cluster metrics refresh triggered'));
    } catch (err: any) {
      toast.error(err.message || L('刷新失败', 'Refresh failed'));
    } finally {
      setTimeout(() => setRefreshing(false), 500);
    }
  };

  const hostRows = overview?.hosts || hosts.map((h) => ({ host: h, metric: undefined }));
  const totalHosts = overview?.totalHosts ?? hosts.length;
  const onlineHosts = overview?.onlineHosts ?? hosts.filter((h) => h.status === 'online').length;
  const memPct = pct(overview?.usedMemBytes || 0, overview?.totalMemBytes || 0);
  const avgCpu = overview?.avgCpuPercent ?? 0;

  return (
    <div className="ops-canvas flex-1 overflow-y-auto p-6">
      {/* Page Header */}
      <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 style={{ color: 'var(--text-primary)' }} className="text-[20px] font-bold tracking-tight">
            {L('集群总览', 'Cluster Overview')}
          </h1>
          <p style={{ color: 'var(--text-muted)' }} className="mt-0.5 text-[13.5px]">
            {L(
              '实时掌握集群算力与节点健康，一键进入多窗同步终端或批量部署',
              'Live cluster telemetry with direct access to Sync Terminal and Batch Operations'
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-secondary)',
            }}
            className="flex items-center gap-1.5 rounded-lg border px-3 py-2 text-[13px] font-medium hover:border-sky-500/50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin text-sky-400' : ''}`} />
            {L('刷新监控', 'Refresh')}
          </button>
          <button
            onClick={() => navigate('/hosts')}
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-secondary)',
            }}
            className="flex items-center gap-1.5 rounded-lg border px-3 py-2 text-[13px] font-medium hover:border-sky-500/50"
          >
            <Plus className="h-3.5 w-3.5" />
            {L('纳管主机', 'Add Host')}
          </button>
          <button
            onClick={() => {
              const online = hosts.filter((h) => h.status === 'online');
              openTerminalHosts(online.length > 0 ? online.slice(0, 9) : hosts.slice(0, 9), true);
              navigate('/terminal');
            }}
            disabled={hosts.length === 0}
            className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-[13px] font-semibold disabled:opacity-40"
          >
            <TerminalIcon className="h-3.5 w-3.5" />
            {L('打开全集群同步终端', 'Cluster Sync Terminal')}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="ops-card rounded-xl p-4">
          <div className="flex items-center justify-between text-[13px]" style={{ color: 'var(--text-muted)' }}>
            <span>{L('在线节点', 'Online Nodes')}</span>
            <Server className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-emerald-400">{onlineHosts}</span>
            <span className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              / {totalHosts} {L('台', 'nodes')}
            </span>
          </div>
          <div
            style={{ backgroundColor: 'var(--bg-surface-subtle)' }}
            className="mt-3 h-1.5 overflow-hidden rounded-full"
          >
            <div
              className="h-full rounded-full bg-emerald-500 transition-[width] duration-300"
              style={{ width: `${totalHosts ? (onlineHosts / totalHosts) * 100 : 0}%` }}
            />
          </div>
        </div>

        <div className="ops-card rounded-xl p-4">
          <div className="flex items-center justify-between text-[13px]" style={{ color: 'var(--text-muted)' }}>
            <span>{L('集群 CPU 平均负载', 'Cluster CPU Avg')}</span>
            <Cpu className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2 font-mono">
            <span style={{ color: 'var(--text-primary)' }} className="text-2xl font-bold">
              {avgCpu.toFixed(1)}%
            </span>
            <span className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              {overview?.totalCpuCores ?? 0} Cores
            </span>
          </div>
          <div
            style={{ backgroundColor: 'var(--bg-surface-subtle)' }}
            className="mt-3 h-1.5 overflow-hidden rounded-full"
          >
            <div
              className={`h-full rounded-full transition-[width] duration-300 ${
                avgCpu > 85 ? 'bg-rose-500' : avgCpu > 65 ? 'bg-amber-500' : 'bg-sky-500'
              }`}
              style={{ width: `${Math.min(100, avgCpu)}%` }}
            />
          </div>
        </div>

        <div className="ops-card rounded-xl p-4">
          <div className="flex items-center justify-between text-[13px]" style={{ color: 'var(--text-muted)' }}>
            <span>{L('集群内存使用率', 'Cluster Memory')}</span>
            <HardDrive className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2 font-mono">
            <span style={{ color: 'var(--text-primary)' }} className="text-2xl font-bold">
              {memPct.toFixed(1)}%
            </span>
            <span className="truncate text-[13px]" style={{ color: 'var(--text-muted)' }}>
              {formatBytes(overview?.usedMemBytes)} / {formatBytes(overview?.totalMemBytes)}
            </span>
          </div>
          <div
            style={{ backgroundColor: 'var(--bg-surface-subtle)' }}
            className="mt-3 h-1.5 overflow-hidden rounded-full"
          >
            <div
              className={`h-full rounded-full transition-[width] duration-300 ${
                memPct > 85 ? 'bg-rose-500' : memPct > 70 ? 'bg-amber-500' : 'bg-sky-500'
              }`}
              style={{ width: `${memPct}%` }}
            />
          </div>
        </div>

        <div className="ops-card rounded-xl p-4">
          <div className="flex items-center justify-between text-[13px]" style={{ color: 'var(--text-muted)' }}>
            <span>{L('NVIDIA GPU 加速卡', 'NVIDIA GPUs')}</span>
            <Zap className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2 font-mono">
            <span className="text-2xl font-bold text-amber-400">{overview?.totalGpus ?? 0}</span>
            <span className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              {L('张在线检测', 'detected')}
            </span>
          </div>
          <div className="mt-3 text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
            {L('自动采集显存、利用率与温度', 'Auto-probes VRAM, utilization & temp')}
          </div>
        </div>
      </div>

      {/* Host Health Matrix */}
      <div className="ops-card mb-6 rounded-xl">
        <div
          style={{ borderColor: 'var(--border-subtle)' }}
          className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3.5"
        >
          <div className="flex items-center gap-2 text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            <Activity className="h-4 w-4 text-sky-400" />
            {L('实时节点矩阵', 'Live Node Matrix')}
          </div>
          <span className="font-mono text-[12.5px]" style={{ color: 'var(--text-muted)' }}>
            {overview?.timestamp
              ? `${L('更新于', 'Updated')} ${formatTime(overview.timestamp)}`
              : L('等待采集...', 'Waiting for metrics...')}
          </span>
        </div>

        {hostRows.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-14 text-center">
            <Server className="mb-3 h-10 w-10 opacity-30" />
            <p className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              {L('尚未添加任何服务器', 'No servers added yet')}
            </p>
            <p className="mt-1 max-w-md text-[13.5px]" style={{ color: 'var(--text-muted)' }}>
              {L(
                '前往「主机与集群」单台添加或批量导入服务器，即可开始全 Web 管控',
                'Add or batch-import servers in Hosts & Clusters to start managing them here'
              )}
            </p>
            <button
              onClick={() => navigate('/hosts')}
              className="ops-btn-primary mt-4 rounded-lg px-4 py-2 text-[13.5px] font-semibold"
            >
              {L('立即添加服务器', 'Add Server Now')}
            </button>
          </div>
        ) : (
          <div className="grid max-h-[460px] grid-cols-1 gap-3.5 overflow-y-auto p-4 md:grid-cols-2 xl:grid-cols-3">
            {hostRows.map(({ host, metric }) => {
              const mPct = metric ? pct(metric.memUsedBytes, metric.memTotalBytes) : 0;
              const dPct = metric ? pct(metric.diskUsedBytes, metric.diskTotalBytes) : 0;
              return (
                <div
                  key={host.id}
                  style={{
                    backgroundColor: 'var(--bg-surface-subtle)',
                    borderColor: 'var(--border-subtle)',
                  }}
                  className="rounded-xl border p-4 hover:border-sky-500/40"
                >
                  <div className="mb-3 flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                            host.status === 'online'
                              ? 'bg-emerald-500'
                              : host.status === 'offline'
                              ? 'bg-rose-500'
                              : 'bg-slate-400'
                          }`}
                        />
                        <span style={{ color: 'var(--text-primary)' }} className="truncate text-[14px] font-semibold">
                          {host.name}
                        </span>
                        {host.gpuCount > 0 && (
                          <span className="font-mono text-[12px] font-medium text-amber-400">
                            · {host.gpuCount} GPU
                          </span>
                        )}
                      </div>
                      <div style={{ color: 'var(--text-muted)' }} className="mt-0.5 truncate font-mono text-[12.5px]">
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
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                          color: 'var(--text-secondary)',
                        }}
                        className="rounded-md border p-1.5 hover:border-sky-500/50 hover:text-sky-400"
                      >
                        <TerminalIcon className="h-3.5 w-3.5" />
                      </button>
                      <button
                        title={L('文件上传', 'File Upload')}
                        onClick={() => {
                          setPreselectedHostIds([host.id]);
                          navigate('/files');
                        }}
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                          color: 'var(--text-secondary)',
                        }}
                        className="rounded-md border p-1.5 hover:border-sky-500/50 hover:text-sky-400"
                      >
                        <FolderUp className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {metric ? (
                    <div className="space-y-2.5 text-[12.5px]">
                      <div>
                        <div className="mb-1 flex justify-between font-mono">
                          <span style={{ color: 'var(--text-muted)' }}>CPU ({host.cpuCores || '-'}c)</span>
                          <span className="font-medium text-sky-400">{metric.cpuPercent.toFixed(1)}%</span>
                        </div>
                        <div
                          style={{ backgroundColor: 'var(--bg-surface)' }}
                          className="h-1.5 overflow-hidden rounded-full"
                        >
                          <div className="h-full rounded-full bg-sky-500" style={{ width: `${metric.cpuPercent}%` }} />
                        </div>
                      </div>
                      <div>
                        <div className="mb-1 flex justify-between font-mono">
                          <span style={{ color: 'var(--text-muted)' }}>{L('内存', 'RAM')}</span>
                          <span style={{ color: 'var(--text-secondary)' }}>
                            {formatBytes(metric.memUsedBytes)} / {formatBytes(metric.memTotalBytes)} ({mPct}%)
                          </span>
                        </div>
                        <div
                          style={{ backgroundColor: 'var(--bg-surface)' }}
                          className="h-1.5 overflow-hidden rounded-full"
                        >
                          <div
                            className={`h-full rounded-full ${mPct > 85 ? 'bg-rose-500' : 'bg-sky-500/80'}`}
                            style={{ width: `${mPct}%` }}
                          />
                        </div>
                      </div>
                      <div
                        style={{ color: 'var(--text-muted)' }}
                        className="flex items-center justify-between pt-0.5 font-mono text-[12px]"
                      >
                        <span>
                          {L('磁盘', 'Disk')} {dPct}%
                        </span>
                        <span>
                          ↓{formatBps(metric.netRxBps)} · ↑{formatBps(metric.netTxBps)}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div
                      style={{ backgroundColor: 'var(--bg-surface)', color: 'var(--text-muted)' }}
                      className="rounded-lg px-3 py-2.5 text-[12.5px]"
                    >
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
        <div className="ops-card rounded-xl p-5">
          <div className="mb-3.5 flex items-center justify-between">
            <h2 style={{ color: 'var(--text-primary)' }} className="text-[15px] font-semibold">
              {L('最近批量任务', 'Recent Batch Tasks')}
            </h2>
            <button onClick={() => navigate('/tasks')} className="text-[13px] font-medium text-sky-400 hover:underline">
              {L('查看全部', 'View all')}
            </button>
          </div>
          {recentTasks.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }} className="py-8 text-center text-[13px]">
              {L('暂无批量执行记录', 'No batch task runs yet')}
            </div>
          ) : (
            <div className="divide-y divide-slate-800/60">
              {recentTasks.map((t) => (
                <div
                  key={t.id}
                  onClick={() => navigate('/tasks')}
                  className="flex cursor-pointer items-center justify-between py-2.5 text-[13px] hover:opacity-90"
                >
                  <div className="min-w-0">
                    <div style={{ color: 'var(--text-primary)' }} className="truncate font-medium">
                      {t.name}
                    </div>
                    <div style={{ color: 'var(--text-muted)' }} className="text-[12px]">
                      {t.createdBy} · {formatTime(t.startedAt)}
                    </div>
                  </div>
                  <div className="ml-3 flex shrink-0 items-center gap-2.5 font-mono text-[12.5px]">
                    <span className="text-emerald-400">
                      {t.successNum} {L('成功', 'ok')}
                    </span>
                    {t.failedNum > 0 && (
                      <span className="text-rose-400">
                        {t.failedNum} {L('失败', 'fail')}
                      </span>
                    )}
                    <span style={{ color: 'var(--text-muted)' }}>{t.status}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="ops-card rounded-xl p-5">
          <div className="mb-3.5 flex items-center justify-between">
            <h2 style={{ color: 'var(--text-primary)' }} className="text-[15px] font-semibold">
              {L('最新操作审计', 'Recent Audit Logs')}
            </h2>
            <button onClick={() => navigate('/audit')} className="text-[13px] font-medium text-sky-400 hover:underline">
              {L('查看全部', 'View all')}
            </button>
          </div>
          {recentAudit.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }} className="py-8 text-center text-[13px]">
              {L('暂无审计日志', 'No audit logs yet')}
            </div>
          ) : (
            <div className="divide-y divide-slate-800/60">
              {recentAudit.map((a) => (
                <div key={a.id} className="flex items-center justify-between py-2.5 text-[13px]">
                  <div className="min-w-0 truncate">
                    <span className="font-mono text-sky-400">{a.action}</span>
                    <span style={{ color: 'var(--text-muted)' }} className="mx-1.5">
                      ·
                    </span>
                    <span style={{ color: 'var(--text-secondary)' }}>{a.targetSummary}</span>
                  </div>
                  <span style={{ color: 'var(--text-muted)' }} className="ml-2 shrink-0 font-mono text-[12px]">
                    {formatTime(a.createdAt)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
