import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Gauge,
  Loader2,
  Play,
  RefreshCw,
  Route,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type {
  Host,
  NetDebugBandwidthResult,
  NetDebugKernelResult,
  NetDebugPathResult,
} from '../../types';
import { formatBytes } from '../../utils/format';

interface Props {
  hostId: string;
  hosts: Host[];
  useSudo: boolean;
  canEdit: boolean;
  onAskAI: (kind: string, summary: string) => void;
}

export const PathKernelTab: React.FC<Props> = ({ hostId, hosts, useSudo, canEdit, onAskAI }) => {
  const { L } = useI18n();
  const [subMode, setSubMode] = useState<'path' | 'kernel' | 'bandwidth'>('path');

  // Path diagnostics state
  const [pathMode, setPathMode] = useState<'mtr' | 'ping' | 'traceroute' | 'mtu'>('mtr');
  const [pathTarget, setPathTarget] = useState('8.8.8.8');
  const [pathCount, setPathCount] = useState(5);
  const [pathNumeric, setPathNumeric] = useState(true);
  const [pathRunning, setPathRunning] = useState(false);
  const [pathRes, setPathRes] = useState<NetDebugPathResult | null>(null);

  // Kernel netstack state
  const [kernelRes, setKernelRes] = useState<NetDebugKernelResult | null>(null);
  const [loadingKernel, setLoadingKernel] = useState(false);

  // Bandwidth test state
  const [bwServerHostId, setBwServerHostId] = useState('');
  const [bwPort, setBwPort] = useState(15201);
  const [bwDur, setBwDur] = useState(5);
  const [bwStreams, setBwStreams] = useState(1);
  const [bwReverse, setBwReverse] = useState(false);
  const [bwRunning, setBwRunning] = useState(false);
  const [bwRes, setBwRes] = useState<NetDebugBandwidthResult | null>(null);

  useEffect(() => {
    if (!bwServerHostId && hosts.length > 1) {
      const other = hosts.find((h) => h.id !== hostId);
      if (other) setBwServerHostId(other.id);
    }
  }, [hosts, hostId, bwServerHostId]);

  const loadKernel = useCallback(async () => {
    if (!hostId) return;
    setLoadingKernel(true);
    try {
      const res = await api.get<NetDebugKernelResult>(`/api/netdebug/${hostId}/kernel?useSudo=${useSudo ? '1' : '0'}`);
      setKernelRes(res);
    } catch (e: any) {
      toast.error(e?.message || L('获取内核网络状态失败', 'Failed to inspect kernel netstack'));
    } finally {
      setLoadingKernel(false);
    }
  }, [hostId, useSudo, L]);

  useEffect(() => {
    if (hostId && subMode === 'kernel') {
      void loadKernel();
    }
  }, [hostId, subMode, loadKernel]);

  const runPath = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setPathRunning(true);
    try {
      const res = await api.post<NetDebugPathResult>('/api/netdebug/diag/path', {
        hostId,
        mode: pathMode,
        target: pathTarget.trim(),
        count: pathCount,
        useNumeric: pathNumeric,
      });
      setPathRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('链路诊断失败', 'Path diagnostic failed'));
    } finally {
      setPathRunning(false);
    }
  };

  const runBandwidth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId || !bwServerHostId) return;
    setBwRunning(true);
    try {
      const res = await api.post<NetDebugBandwidthResult>('/api/netdebug/diag/bandwidth', {
        clientHostId: hostId,
        serverHostId: bwServerHostId,
        port: bwPort,
        durationSec: bwDur,
        streams: bwStreams,
        reverse: bwReverse,
      });
      setBwRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('节点测速失败', 'Bandwidth test failed'));
    } finally {
      setBwRunning(false);
    }
  };

  const keyTCPFields = [
    'ActiveOpens',
    'PassiveOpens',
    'AttemptFails',
    'EstabResets',
    'CurrEstab',
    'OutSegs',
    'RetransSegs',
    'InErrs',
    'OutRsts',
    'ListenOverflows',
    'ListenDrops',
    'TCPTimeouts',
    'TCPSynRetrans',
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Sub-mode switch */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-0.5 text-[13px]">
          <button
            type="button"
            onClick={() => setSubMode('path')}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subMode === 'path' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
            }`}
          >
            <Route className="h-3.5 w-3.5" />
            {L('Ping / MTR / Path MTU', 'Ping / MTR / Path MTU')}
          </button>
          <button
            type="button"
            onClick={() => setSubMode('kernel')}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subMode === 'kernel' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
            }`}
          >
            <Cpu className="h-3.5 w-3.5" />
            {L('内核协议栈与丢包体检', 'Kernel Netstack & Drops')}
          </button>
          <button
            type="button"
            onClick={() => setSubMode('bandwidth')}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subMode === 'bandwidth' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
            }`}
          >
            <Gauge className="h-3.5 w-3.5" />
            {L('集群节点间带宽测速', 'Node-to-Node Bandwidth')}
          </button>
        </div>

        {subMode === 'kernel' && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!kernelRes}
              onClick={() => {
                if (!kernelRes) return;
                onAskAI('kernel-netstack', JSON.stringify(kernelRes, null, 2));
              }}
              className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] disabled:opacity-40"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {L('AI 调优建议', 'AI Diagnose')}
            </button>
            <button
              type="button"
              disabled={loadingKernel || !hostId}
              onClick={() => void loadKernel()}
              className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-[13px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingKernel ? 'animate-spin' : ''}`} />
              {L('刷新', 'Refresh')}
            </button>
          </div>
        )}
      </div>

      {/* 1. Path Diagnostics */}
      {subMode === 'path' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
          <form onSubmit={runPath} className="ops-card flex flex-wrap items-center gap-2.5 rounded-xl p-3.5">
            <select
              value={pathMode}
              onChange={(e) => setPathMode(e.target.value as any)}
              className="ops-input rounded-lg px-2.5 py-1.5 text-[13px]"
            >
              <option value="mtr">MTR (Traceroute + Loss)</option>
              <option value="ping">Ping</option>
              <option value="traceroute">Traceroute</option>
              <option value="mtu">{L('Path MTU 黑洞探测', 'Path MTU Discovery')}</option>
            </select>
            <input
              value={pathTarget}
              onChange={(e) => setPathTarget(e.target.value)}
              required
              placeholder={L('目标 IP 或域名', 'Target IP or hostname')}
              className="ops-input min-w-[220px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            {(pathMode === 'ping' || pathMode === 'mtr') && (
              <div className="flex items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
                <span>{L('次数', 'Count')}</span>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={pathCount}
                  onChange={(e) => setPathCount(Number(e.target.value) || 5)}
                  className="ops-input w-16 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
                />
              </div>
            )}
            <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <input type="checkbox" checked={pathNumeric} onChange={(e) => setPathNumeric(e.target.checked)} className="accent-[var(--accent)]" />
              {L('仅显示 IP (-n)', 'Numeric (-n)')}
            </label>
            {canEdit && (
              <button
                type="submit"
                disabled={pathRunning || !hostId}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {pathRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {pathRunning ? L('探测中...', 'Probing...') : L('开始诊断', 'Run')}
              </button>
            )}
          </form>

          {pathRes && (
            <div className="ops-card space-y-3 rounded-xl p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[13px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded px-2 py-0.5 text-[12px] font-semibold ${pathRes.reachable ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]' : 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'}`}>
                    {pathRes.reachable ? 'REACHABLE' : 'UNREACHABLE'}
                  </span>
                  <span className="text-[var(--text-primary)]">{pathRes.target}</span>
                  {pathRes.discoveredMtu ? (
                    <span className="rounded bg-[var(--accent-soft)] px-2 py-0.5 font-semibold text-[var(--accent-text)]">
                      Path MTU = {pathRes.discoveredMtu} bytes
                    </span>
                  ) : (
                    <span className="text-[var(--text-secondary)]">
                      Loss: {pathRes.lossPct.toFixed(1)}% · Avg: {pathRes.avgMs.toFixed(1)}ms
                    </span>
                  )}
                  <span className="text-[var(--text-muted)]">({pathRes.engine})</span>
                </div>
                <button
                  type="button"
                  onClick={() => onAskAI('path-diag', JSON.stringify(pathRes, null, 2))}
                  className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 font-sans text-[12px] text-[var(--accent-text)]"
                >
                  <Sparkles className="h-3 w-3" />
                  {L('AI 诊断', 'AI Diagnose')}
                </button>
              </div>

              {pathRes.hops && pathRes.hops.length > 0 && (() => {
                // Static hop-by-hop visual request path diagram (highlights packet loss, timeouts & latency spikes)
                let prevValidMs = 0;
                const hopNodes = pathRes.hops.map((h) => {
                  const isTimeout =
                    !h.host || h.host === '*' || h.host === '???' || h.host.toLowerCase().includes('waiting');
                  const deltaMs = !isTimeout && prevValidMs > 0 ? h.avgMs - prevValidMs : 0;
                  if (!isTimeout && h.avgMs > 0) prevValidMs = h.avgMs;

                  let status: 'ok' | 'warn' | 'error' = 'ok';
                  let issueLabel = '';
                  if (isTimeout || h.lossPct >= 20) {
                    status = 'error';
                    issueLabel = isTimeout
                      ? L('超时无响应 (*)', 'Timeout (*)')
                      : `${L('丢包', 'Loss')} ${h.lossPct.toFixed(0)}%`;
                  } else if (h.lossPct > 0) {
                    status = 'warn';
                    issueLabel = `${L('丢包', 'Loss')} ${h.lossPct.toFixed(1)}%`;
                  } else if (h.avgMs >= 120 || deltaMs >= 60) {
                    status = 'warn';
                    issueLabel =
                      deltaMs >= 60
                        ? `${L('延迟激增', 'Spike')} +${deltaMs.toFixed(0)}ms`
                        : `${L('高延迟', 'High RTT')} ${h.avgMs.toFixed(0)}ms`;
                  }
                  return { hop: h, isTimeout, status, issueLabel };
                });

                const problemHops = hopNodes.filter((n) => n.status !== 'ok');

                return (
                  <>
                    <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        <span className="font-semibold text-[var(--text-primary)]">
                          {L('逐跳请求路径图', 'Hop-by-Hop Request Path')}
                        </span>
                        {problemHops.length > 0 ? (
                          <span className="flex items-center gap-1 font-medium text-rose-600 dark:text-rose-300">
                            <AlertTriangle className="h-3.5 w-3.5" />
                            {L(
                              `标出 ${problemHops.length} 个异常/告警跃点：${problemHops.slice(0, 3).map((n) => `Hop ${n.hop.hop} (${n.issueLabel})`).join('、')}`,
                              `${problemHops.length} problematic hop(s): ${problemHops.slice(0, 3).map((n) => `Hop ${n.hop.hop} (${n.issueLabel})`).join(', ')}`
                            )}
                          </span>
                        ) : (
                          <span className="flex items-center gap-1 text-emerald-600 dark:text-emerald-300">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {L('全路径跃点正常，无丢包或明显延迟突增', 'All hops healthy (no loss or latency spike)')}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-2">
                        {/* Source Node */}
                        <div className="shrink-0 rounded-lg border border-sky-500/40 bg-[var(--bg-surface)] px-2.5 py-2 font-mono text-[11.5px]">
                          <div className="text-[10px] font-semibold text-sky-500">SRC</div>
                          <div className="mt-0.5 font-semibold text-[var(--text-primary)]">
                            {hosts.find((x) => x.id === hostId)?.name || L('本机', 'Local')}
                          </div>
                          <div className="text-[10.5px] text-[var(--text-muted)]">0.0 ms</div>
                        </div>

                        {hopNodes.map(({ hop, isTimeout, status, issueLabel }) => (
                          <React.Fragment key={hop.hop}>
                            <div className="flex shrink-0 flex-col items-center">
                              <ArrowRight
                                className={`h-4 w-4 ${
                                  status === 'error'
                                    ? 'text-rose-500'
                                    : status === 'warn'
                                    ? 'text-amber-500'
                                    : 'text-emerald-500/80'
                                }`}
                              />
                            </div>
                            <div
                              className={`min-w-[126px] shrink-0 rounded-lg border px-2.5 py-2 font-mono text-[11.5px] ${
                                status === 'error'
                                  ? 'border-rose-500/60 bg-rose-500/10'
                                  : status === 'warn'
                                  ? 'border-amber-500/60 bg-amber-500/10'
                                  : 'border-[var(--border-subtle)] bg-[var(--bg-surface)]'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2 text-[10px]">
                                <span className="font-semibold text-[var(--text-muted)]">HOP {hop.hop}</span>
                                {status === 'error' ? (
                                  <XCircle className="h-3.5 w-3.5 text-rose-500" />
                                ) : status === 'warn' ? (
                                  <AlertTriangle className="h-3.5 w-3.5 text-amber-500" />
                                ) : (
                                  <CheckCircle2 className="h-3 w-3 text-emerald-500" />
                                )}
                              </div>
                              <div
                                className="mt-0.5 max-w-[150px] truncate font-semibold text-[var(--text-primary)]"
                                title={hop.host}
                              >
                                {hop.host || '*'}
                              </div>
                              <div className="mt-0.5 flex items-center justify-between gap-2 text-[10.5px]">
                                <span className="text-[var(--text-secondary)]">
                                  {isTimeout ? '—' : `${hop.avgMs.toFixed(1)} ms`}
                                </span>
                                {issueLabel && (
                                  <span
                                    className={`rounded px-1 py-0.2 text-[10px] font-semibold ${
                                      status === 'error'
                                        ? 'bg-rose-500/20 text-rose-600 dark:text-rose-300'
                                        : 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                                    }`}
                                  >
                                    {issueLabel}
                                  </span>
                                )}
                              </div>
                            </div>
                          </React.Fragment>
                        ))}
                      </div>
                    </div>

                    <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                      <table className="w-full text-left font-mono text-[12px]">
                        <thead className="ops-table-head border-b">
                          <tr>
                            <th className="w-14 px-3 py-1.5">Hop</th>
                            <th className="px-3 py-1.5">Host</th>
                            <th className="w-20 px-3 py-1.5 text-right">Loss%</th>
                            <th className="w-20 px-3 py-1.5 text-right">Avg</th>
                            <th className="w-20 px-3 py-1.5 text-right">Best</th>
                            <th className="w-20 px-3 py-1.5 text-right">Worst</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)]">
                          {pathRes.hops.map((h) => (
                            <tr key={h.hop} className="hover:bg-[var(--bg-surface-subtle)]">
                              <td className="px-3 py-1.5 text-[var(--text-muted)]">{h.hop}</td>
                              <td className="px-3 py-1.5 text-[var(--text-primary)]">{h.host}</td>
                              <td className={`px-3 py-1.5 text-right ${h.lossPct > 0 ? 'font-semibold text-[var(--status-danger-text)]' : 'text-[var(--status-ok-text)]'}`}>
                                {h.lossPct.toFixed(1)}%
                              </td>
                              <td className="px-3 py-1.5 text-right text-[var(--text-primary)]">{h.avgMs.toFixed(1)} ms</td>
                              <td className="px-3 py-1.5 text-right text-[var(--text-muted)]">{h.bestMs.toFixed(1)} ms</td>
                              <td className="px-3 py-1.5 text-right text-[var(--text-muted)]">{h.worstMs.toFixed(1)} ms</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                );
              })()}

              <pre className="max-h-60 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-secondary)]">
                {pathRes.rawOutput}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* 2. Kernel Netstack & Drop Inspector */}
      {subMode === 'kernel' && (
        <div className="flex-1 space-y-4 overflow-y-auto">
          {loadingKernel ? (
            <div className="ops-card flex items-center justify-center gap-2 rounded-xl py-16 text-[13px] text-[var(--text-muted)]">
              <Loader2 className="h-4 w-4 animate-spin" />
              {L('正在读取 /proc/net 协议栈与丢包计数器...', 'Reading /proc/net kernel counters...')}
            </div>
          ) : kernelRes ? (
            <>
              {/* Automated Health Alerts */}
              {kernelRes.alerts.length > 0 ? (
                <div className="space-y-2">
                  {kernelRes.alerts.map((a, i) => (
                    <div
                      key={i}
                      className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-[13px] ${
                        a.severity === 'danger'
                          ? 'border-[var(--status-danger)]/40 bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                          : 'border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                      }`}
                    >
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                      <div>
                        <span className="font-mono font-semibold">[{a.category}] {a.metric} = {a.value}</span>
                        <span className="ml-2">{a.message}</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-xl border border-[var(--status-ok)]/35 bg-[var(--status-ok-soft)] px-4 py-2.5 text-[13px] text-[var(--status-ok-text)]">
                  <CheckCircle2 className="h-4 w-4" />
                  {L('未检测到内核队列溢出、conntrack 满载或显著网卡丢包告警', 'No kernel queue overflows, conntrack saturation, or NIC drop alerts detected')}
                </div>
              )}

              {/* Conntrack bar + TCP counters */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="ops-card space-y-3 rounded-xl p-4 lg:col-span-7">
                  <div className="flex items-center justify-between">
                    <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                      {L('TCP/UDP 内核协议栈关键计数 (/proc/net/snmp)', 'Kernel TCP/UDP Counters')}
                    </h3>
                    <span className="font-mono text-[12px] text-[var(--text-muted)]">{kernelRes.engine}</span>
                  </div>
                  {kernelRes.conntrackMax > 0 && (
                    <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                      <div className="flex items-center justify-between font-mono text-[12px]">
                        <span className="text-[var(--text-secondary)]">nf_conntrack</span>
                        <span className="text-[var(--text-primary)]">
                          {kernelRes.conntrackCount} / {kernelRes.conntrackMax} ({kernelRes.conntrackPct}%)
                        </span>
                      </div>
                      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                        <div
                          className={`h-full rounded-full ${kernelRes.conntrackPct >= 80 ? 'bg-[var(--status-danger)]' : 'bg-[var(--accent)]'}`}
                          style={{ width: `${Math.min(100, Math.max(1, kernelRes.conntrackPct))}%` }}
                        />
                      </div>
                    </div>
                  )}
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    {keyTCPFields.map((k) => {
                      const val = kernelRes.tcpStats[k] ?? 0;
                      const bad = (k === 'ListenOverflows' || k === 'ListenDrops' || k === 'InErrs') && val > 0;
                      return (
                        <div key={k} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-2">
                          <div className="truncate font-mono text-[11.5px] text-[var(--text-muted)]">{k}</div>
                          <div className={`mt-0.5 font-mono text-[14px] font-semibold ${bad ? 'text-[var(--status-danger-text)]' : 'text-[var(--text-primary)]'}`}>
                            {val.toLocaleString()}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Key sysctl params */}
                <div className="ops-card space-y-2.5 rounded-xl p-4 lg:col-span-5">
                  <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                    {L('关键网络 Sysctl 参数', 'Key Network Sysctl Parameters')}
                  </h3>
                  <div className="divide-y divide-[var(--border-subtle)] font-mono text-[12px]">
                    {Object.entries(kernelRes.sysctl).map(([k, v]) => (
                      <div key={k} className="flex items-center justify-between gap-2 py-1.5">
                        <span className="truncate text-[var(--text-muted)]" title={k}>{k}</span>
                        <span className="shrink-0 font-semibold text-[var(--text-primary)]">{v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* NIC RX/TX drops & errors */}
              <div className="ops-card overflow-hidden rounded-xl">
                <div className="border-b border-[var(--border-subtle)] px-4 py-2.5 text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {L('网卡收发与丢包统计 (/proc/net/dev)', 'NIC Counters & Drops (/proc/net/dev)')}
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-[12px]">
                    <thead className="ops-table-head border-b">
                      <tr>
                        <th className="px-3 py-2">Interface</th>
                        <th className="px-3 py-2 text-right">RX Bytes</th>
                        <th className="px-3 py-2 text-right">RX Err / Drop</th>
                        <th className="px-3 py-2 text-right">TX Bytes</th>
                        <th className="px-3 py-2 text-right">TX Err / Drop</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)]">
                      {kernelRes.interfaces.map((nic) => (
                        <tr key={nic.name} className="hover:bg-[var(--bg-surface-subtle)]">
                          <td className="px-3 py-1.5 font-semibold text-[var(--text-primary)]">{nic.name}</td>
                          <td className="px-3 py-1.5 text-right text-[var(--text-secondary)]">{formatBytes(nic.rxBytes)}</td>
                          <td className={`px-3 py-1.5 text-right ${nic.rxErrs > 0 || nic.rxDrop > 0 ? 'font-semibold text-[var(--status-warn-text)]' : 'text-[var(--text-muted)]'}`}>
                            {nic.rxErrs} / {nic.rxDrop}
                          </td>
                          <td className="px-3 py-1.5 text-right text-[var(--text-secondary)]">{formatBytes(nic.txBytes)}</td>
                          <td className={`px-3 py-1.5 text-right ${nic.txErrs > 0 || nic.txDrop > 0 ? 'font-semibold text-[var(--status-warn-text)]' : 'text-[var(--text-muted)]'}`}>
                            {nic.txErrs} / {nic.txDrop}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* 3. Node-to-Node Bandwidth Test */}
      {subMode === 'bandwidth' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          <form onSubmit={runBandwidth} className="ops-card flex flex-wrap items-center gap-2.5 rounded-xl p-3.5">
            <div className="flex items-center gap-1.5 text-[13px] text-[var(--text-secondary)]">
              <span>{L('目标接收端主机', 'Server Host')}:</span>
              <select
                value={bwServerHostId}
                onChange={(e) => setBwServerHostId(e.target.value)}
                className="ops-input rounded-lg px-2.5 py-1.5 text-[13px]"
              >
                <option value="">{L('选择目标主机', 'Select server host')}</option>
                {hosts
                  .filter((h) => h.id !== hostId)
                  .map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name} ({h.host})
                    </option>
                  ))}
              </select>
            </div>
            <div className="flex items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <span>Port</span>
              <input
                type="number"
                value={bwPort}
                onChange={(e) => setBwPort(Number(e.target.value) || 15201)}
                className="ops-input w-20 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
              />
              <span>{L('时长(s)', 'Sec')}</span>
              <input
                type="number"
                min={2}
                max={30}
                value={bwDur}
                onChange={(e) => setBwDur(Number(e.target.value) || 5)}
                className="ops-input w-16 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
              />
              <span>{L('并发流', 'Streams')}</span>
              <input
                type="number"
                min={1}
                max={8}
                value={bwStreams}
                onChange={(e) => setBwStreams(Number(e.target.value) || 1)}
                className="ops-input w-14 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
              />
            </div>
            <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <input type="checkbox" checked={bwReverse} onChange={(e) => setBwReverse(e.target.checked)} className="accent-[var(--accent)]" />
              {L('反向测速 (-R)', 'Reverse')}
            </label>
            {canEdit && (
              <button
                type="submit"
                disabled={bwRunning || !hostId || !bwServerHostId}
                className="ops-btn-primary ml-auto flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {bwRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Gauge className="h-3.5 w-3.5" />}
                {bwRunning ? L('测速中...', 'Testing...') : L('开始测速', 'Run Speed Test')}
              </button>
            )}
          </form>

          <p className="text-[12.5px] text-[var(--text-muted)]">
            {L(
              '优先自动使用两端 iperf3 测速；如未安装 iperf3，将自动无缝降级为免安装 Python3 多流 TCP 吞吐压测。',
              'Uses iperf3 when installed on both nodes; automatically falls back to a zero-install Python3 multi-stream TCP throughput test.'
            )}
          </p>

          {bwRes && (
            <div className="ops-card space-y-3 rounded-xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {bwRes.clientHostName} → {bwRes.serverHostName} (:{bwRes.port})
                </div>
                <span className="font-mono text-[12px] text-[var(--text-muted)]">
                  Engine: {bwRes.engine} · {bwRes.durationSec}s
                </span>
              </div>
              {bwRes.error ? (
                <div className="rounded-lg bg-[var(--status-danger-soft)] p-3 font-mono text-[12.5px] text-[var(--status-danger-text)]">
                  {bwRes.error}
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-4">
                    <div className="text-[12px] text-[var(--text-muted)]">{L('平均吞吐带宽', 'Throughput')}</div>
                    <div className="mt-1 font-mono text-[24px] font-bold text-[var(--accent-text)]">
                      {bwRes.mbps >= 1000 ? `${(bwRes.mbps / 1000).toFixed(2)} Gbps` : `${bwRes.mbps.toFixed(1)} Mbps`}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-4">
                    <div className="text-[12px] text-[var(--text-muted)]">{L('传输数据量', 'Data Transferred')}</div>
                    <div className="mt-1 font-mono text-[20px] font-semibold text-[var(--text-primary)]">
                      {formatBytes(bwRes.bytesSent)}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-4">
                    <div className="text-[12px] text-[var(--text-muted)]">{L('TCP 重传数', 'Retransmits')}</div>
                    <div className="mt-1 font-mono text-[20px] font-semibold text-[var(--text-primary)]">
                      {bwRes.retransmits ?? '—'}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
